// SPDX-License-Identifier: GPL-2.0
/*
 * A foreign kernel in miniature, on the FKI exports (<linux/fki.h>): one
 * user context that never stops by itself, run as FKI's callers run theirs,
 * with interrupts off from fki_enter() to fki_leave().
 *
 * Before each run the CPU waits, interrupts off, for a spinlock that the
 * other CPU holds across more than one tick.  The wait blocks the vCPU
 * (DESIGN.md §6) and takes the tick that ends it off the notification.
 * That event must still end the run that follows (DESIGN.md §5.4): the
 * context does not stop, and the tick is not sent a second time.
 * tests/run-fkispintest-arm64.sh.
 */
#include <linux/completion.h>
#include <linux/delay.h>
#include <linux/fki.h>
#include <linux/kthread.h>
#include <linux/ktime.h>
#include <linux/module.h>
#include <linux/sched.h>
#include <linux/sizes.h>
#include <linux/smp.h>
#include <linux/spinlock.h>
#include <l4h_sys.h>

#define HIGH_VA		0xffffffe000000000ul	/* the foreign kernel's memory */
#define FAKE_PA		0x800000000ull		/* and its own address for it */
#define USER_VA		0x10000000ul
#define ROUNDS		10
#define HOLD_MS		40			/* several ticks */
/* An event ends a run at once; QEMU/TCG may take some milliseconds. */
#define LATE_NS		(200 * NSEC_PER_MSEC)
/* A run still going by now is held: only a new event ends it. */
#define RESCUE_NS	(3ull * NSEC_PER_SEC)

static struct fki_region mem;
static void *as, *utcb;
static struct task_struct *holder, *runner;
static DEFINE_SPINLOCK(gate);
static int want_hold, held;
static u64 run_start;		/* when the run in progress began (0: none) */
static unsigned int rescues;
static DECLARE_COMPLETION(done);

static void new_event(void *unused)
{
}

static bool run_ends(u64 t0, u64 by_ns)
{
	while (READ_ONCE(run_start) == t0 && !kthread_should_stop()) {
		if (ktime_get_ns() - t0 > by_ns)
			return false;
		usleep_range(1000, 2000);
	}
	return true;
}

/* CPU 0: holds the lock when asked, and ends a run that nothing else ends:
 * first as Linux would ask for the CPU (a call-function request, which sends
 * no signal while an earlier one is not handled), then with a signal. */
static int holder_fn(void *unused)
{
	while (!kthread_should_stop()) {
		u64 t0;

		if (smp_load_acquire(&want_hold)) {
			spin_lock(&gate);
			WRITE_ONCE(want_hold, 0);
			WRITE_ONCE(held, 1);
			mdelay(HOLD_MS);
			spin_unlock(&gate);
		}
		t0 = READ_ONCE(run_start);
		if (t0 && ktime_get_ns() - t0 > RESCUE_NS) {
			rescues++;
			pr_err("FKISPIN: a run is held for %llu ms; a call-function request for CPU 1\n",
			       (ktime_get_ns() - t0) / NSEC_PER_MSEC);
			smp_call_function_single(1, new_event, NULL, 0);
			if (!run_ends(t0, 2 * RESCUE_NS)) {
				pr_err("FKISPIN: still held after %llu ms; a reschedule signal for CPU 1\n",
				       (ktime_get_ns() - t0) / NSEC_PER_MSEC);
				kick_process(runner);
			}
			if (!run_ends(t0, 3 * RESCUE_NS)) {
				pr_err("FKISPIN: FAIL the run is still held after %llu ms\n",
				       (ktime_get_ns() - t0) / NSEC_PER_MSEC);
				return 0;
			}
		}
		usleep_range(500, 1000);
	}
	return 0;
}

/* CPU 1: the foreign kernel. */
static int runner_fn(void *unused)
{
	static const struct fki_pac_keys no_keys;
	struct fki_pac_keys saved;
	struct fki_utcb_regs regs = { .pc = USER_VA };
	struct fki_utcb_stop stop = { 0 };
	u64 worst = 0;
	int round = 0, blocked = 0, faults = 0, err = 0;

	utcb = fki_utcb_create(as);
	if (!utcb) {
		pr_err("FKISPIN: FAIL no user context\n");
		err = -ENOMEM;
	}
	while (!err && round < ROUNDS) {
		unsigned long cookie = fki_enter(&no_keys, &saved);
		unsigned long waits;
		bool waited;
		u64 t0, dt;

		/* Wait for the lock, blocked, until ticks have come. Only this
		 * CPU clears held, and CPU 0 sees that before it sees the
		 * request: this CPU then sees the lock taken even if it gets
		 * no CPU time while the lock is held. */
		WRITE_ONCE(held, 0);
		smp_store_release(&want_hold, 1);
		while (!READ_ONCE(held))
			cpu_relax();
		/* A wait that blocked has collected the event that ended it.
		 * Without one (this CPU came late) the run tests nothing. */
		waits = READ_ONCE(l4h_vcpus[raw_smp_processor_id()].pv_waits);
		spin_lock(&gate);
		spin_unlock(&gate);
		waited = READ_ONCE(l4h_vcpus[raw_smp_processor_id()].pv_waits) != waits;
		blocked += waited;
		for (;;) {
			int m;

			t0 = ktime_get_ns();
			WRITE_ONCE(run_start, t0);
			err = fki_utcb_run(utcb, &regs, &stop);
			dt = ktime_get_ns() - t0;
			WRITE_ONCE(run_start, 0);
			if (err || stop.kind != FKI_STOP_PAGEFAULT)
				break;
			/* As a foreign kernel does: map the page and run
			 * again, interrupts still off. */
			if (++faults > 8) {
				err = -ELOOP;
				break;
			}
			m = fki_as_map(as, USER_VA, mem.pa, PAGE_SIZE,
				       FKI_PROT_READ | FKI_PROT_EXEC);
			if (m < 0) {
				err = m;
				break;
			}
		}
		fki_leave(cookie, &saved);
		if (err) {
			pr_err("FKISPIN: FAIL run: %d (stop %d at %llx)\n", err, stop.kind, stop.fault_addr);
			break;
		}
		if (stop.kind != FKI_STOP_INTERRUPT) {
			pr_err("FKISPIN: FAIL stop %d at %llx, not an interrupt\n", stop.kind, stop.fault_ip);
			err = -EIO;
			break;
		}
		pr_info("FKISPIN: run %d ended after %llu us%s\n", round, dt / NSEC_PER_USEC,
			waited ? "" : " (no blocked wait before it)");
		worst = max(worst, dt);
		round++;
		cond_resched();
	}
	if (!err) {
		if (worst > LATE_NS || rescues)
			pr_err("FKISPIN: FAIL a collected event did not end the run: longest %llu ms, %u ended only by a new event\n",
			       worst / NSEC_PER_MSEC, rescues);
		else if (!blocked)
			pr_err("FKISPIN: FAIL no run began with a collected event: CPU 1 did not block for the lock\n");
		else
			pr_info("FKISPIN: PASS %d runs, %d after a blocked wait, longest %llu us\n",
				round, blocked, worst / NSEC_PER_USEC);
	}
	complete(&done);
	while (!kthread_should_stop()) {
		set_current_state(TASK_INTERRUPTIBLE);
		if (!kthread_should_stop())
			schedule();
		__set_current_state(TASK_RUNNING);
	}
	return 0;
}

static struct task_struct *start(int (*fn)(void *), int cpu, const char *name)
{
	struct task_struct *t = kthread_create(fn, NULL, "%s", name);

	if (IS_ERR(t))
		return NULL;
	kthread_bind(t, cpu);
	wake_up_process(t);
	return t;
}

static int __init fkispin_init(void)
{
	int err;

	if (num_online_cpus() < 2 || !(fki_caps() & FKI_CAP_HIGH_WINDOW)) {
		pr_info("FKISPIN: SKIP %u CPUs, FKI capabilities %lx (fki.enable=1?)\n",
			num_online_cpus(), fki_caps());
		return 0;
	}
	err = fki_kmem_alloc(SZ_2M, HIGH_VA, FAKE_PA, &mem);
	if (err) {
		pr_err("FKISPIN: FAIL foreign kernel memory: %d\n", err);
		return 0;
	}
	*(u32 *)mem.va = 0x14000000;	/* b . */
	fki_icache_flush((unsigned long)mem.va, PAGE_SIZE);
	as = fki_as_create();
	if (!as) {
		pr_err("FKISPIN: FAIL no address space\n");
		goto out;
	}
	holder = start(holder_fn, 0, "fkispin-hold");
	runner = holder ? start(runner_fn, 1, "fkispin-run") : NULL;
	if (!runner) {
		pr_err("FKISPIN: FAIL no threads\n");
		goto out;
	}
	wait_for_completion(&done);
out:
	if (runner)
		kthread_stop(runner);
	if (holder)
		kthread_stop(holder);
	if (utcb)
		fki_utcb_destroy(utcb);
	if (as)
		fki_as_destroy(as);
	fki_kmem_free(&mem);
	return 0;
}

static void __exit fkispin_exit(void)
{
}

module_init(fkispin_init);
module_exit(fkispin_exit);
MODULE_DESCRIPTION("A collected event ends an FKI user run");
MODULE_LICENSE("GPL");
