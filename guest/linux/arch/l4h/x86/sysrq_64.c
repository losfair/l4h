/*
 * Copyright 2003 PathScale, Inc.
 *
 * Licensed under the GPL
 */

#include <linux/kallsyms.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/sched/debug.h>
#include <linux/utsname.h>
#include <asm/current.h>
#include <asm/ptrace.h>
#include <asm/stacktrace.h>
#include <irq_kern.h>

static DEFINE_PER_CPU(bool, showing_irq_trace);

static void print_irq_frame(void *data, unsigned long address, int reliable)
{
	unsigned int *printed = data;
	char name[KSYM_NAME_LEN];

	if (*printed >= 16 || lookup_symbol_name(address, name))
		return;
	pr_info("  %s%s\n", reliable ? "" : "? ", name);
	(*printed)++;
}

/* The watchdog passes get_irq_regs() here. A kernel poll has no saved
 * registers. Show only known symbols on the reporting thread's live stack.
 */
static noinline void show_irq_trace(void)
{
	static const struct stacktrace_ops ops = { .address = print_irq_frame };
	bool *busy = raw_cpu_ptr(&showing_irq_trace);
	unsigned int printed = 0;

	if (READ_ONCE(*busy))
		return;
	WRITE_ONCE(*busy, true);
	pr_info("l4h: no saved kernel IRQ registers. Current handler stack:\n");
	if (!current->thread.segv_regs)
		dump_trace(current, &ops, &printed);
	if (!printed)
		pr_info("  unavailable\n");
	WRITE_ONCE(*busy, false);
}

void show_regs(struct pt_regs *regs)
{
	if (l4h_is_kernel_irq_regs(regs)) {
		show_irq_trace();
		return;
	}

	printk("\n");
	print_modules();
	printk(KERN_INFO "Pid: %d, comm: %.20s %s %s\n", task_pid_nr(current),
		current->comm, print_tainted(), init_utsname()->release);
	printk(KERN_INFO "RIP: %04lx:%pS\n", PT_REGS_CS(regs) & 0xffff,
	       (void *)PT_REGS_IP(regs));
	printk(KERN_INFO "RSP: %016lx  EFLAGS: %08lx\n", PT_REGS_SP(regs),
	       PT_REGS_EFLAGS(regs));
	printk(KERN_INFO "RAX: %016lx RBX: %016lx RCX: %016lx\n",
	       PT_REGS_AX(regs), PT_REGS_BX(regs), PT_REGS_CX(regs));
	printk(KERN_INFO "RDX: %016lx RSI: %016lx RDI: %016lx\n",
	       PT_REGS_DX(regs), PT_REGS_SI(regs), PT_REGS_DI(regs));
	printk(KERN_INFO "RBP: %016lx R08: %016lx R09: %016lx\n",
	       PT_REGS_BP(regs), PT_REGS_R8(regs), PT_REGS_R9(regs));
	printk(KERN_INFO "R10: %016lx R11: %016lx R12: %016lx\n",
	       PT_REGS_R10(regs), PT_REGS_R11(regs), PT_REGS_R12(regs));
	printk(KERN_INFO "R13: %016lx R14: %016lx R15: %016lx\n",
	       PT_REGS_R13(regs), PT_REGS_R14(regs), PT_REGS_R15(regs));
}
