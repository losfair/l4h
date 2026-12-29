/* SPDX-License-Identifier: GPL-2.0 */
/* The real user-run loop and event collector, with a model of the vCPU's
 * endpoint and its bound notification.  x86_64 only (run-providercheck.sh). */
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <l4h/guest.h>

#define L4H_PROVIDER_PRIVATE_H
#define L4H_PROVIDER_FEATURES_VIRT 0
#define VCPU_CAP(v, which) L4H_CPTR(L4H_SLOT_VCPU(v) + (which))
#define l4h_BUG_ON(c) assert(!(c))
#define printk printf
#define panic(...) (printf(__VA_ARGS__), abort())
#define l4h_uctx_describe(badge) ((void)(badge))

typedef unsigned long seL4_Word;
typedef struct { seL4_Word label, length; } seL4_MessageInfo_t;
typedef struct {
	seL4_Word rip, rsp, rflags, rax, rbx, rcx, rdx, rsi, rdi, rbp;
	seL4_Word r8, r9, r10, r11, r12, r13, r14, r15, fs_base, gs_base;
} seL4_UserContext;
typedef struct { seL4_Word words[120]; } seL4_IPCBuffer;
enum {
	seL4_UnknownSyscall_RAX, seL4_UnknownSyscall_RBX, seL4_UnknownSyscall_RCX,
	seL4_UnknownSyscall_RDX, seL4_UnknownSyscall_RSI, seL4_UnknownSyscall_RDI,
	seL4_UnknownSyscall_RBP, seL4_UnknownSyscall_R8, seL4_UnknownSyscall_R9,
	seL4_UnknownSyscall_R10, seL4_UnknownSyscall_R11, seL4_UnknownSyscall_R12,
	seL4_UnknownSyscall_R13, seL4_UnknownSyscall_R14, seL4_UnknownSyscall_R15,
	seL4_UnknownSyscall_FaultIP, seL4_UnknownSyscall_SP, seL4_UnknownSyscall_FLAGS,
	seL4_UnknownSyscall_Syscall,
};
enum { seL4_VMFault_IP, seL4_VMFault_Addr, seL4_VMFault_PrefetchFault, seL4_VMFault_FSR };
enum { seL4_UserException_FaultIP, seL4_UserException_Number = 3, seL4_UserException_Code };
enum { seL4_Fault_UnknownSyscall = 2, seL4_Fault_UserException, seL4_Fault_VMFault = 5 };
enum { seL4_IllegalOperation = 3, seL4_PageBits = 12, seL4_FPUStateSize = 512 };

struct l4h_vcpu l4h_vcpus[L4H_MAX_VCPUS];
unsigned long long l4h_tsc_hz;
static const struct l4h_bootinfo bootinfo;
const struct l4h_bootinfo *l4h_bootinfo = &bootinfo;
static struct { unsigned int stray_once; } provider;
#define l4h_provider_state() (&provider)

static struct l4h_event_page page;
static seL4_Word mr[64];
/* The bound notification's badge, the context's queued fault, and how often
 * the vCPU signalled itself. */
static seL4_Word ntfn;
static int fault_queued, self_signals;
static unsigned long task_badge;

struct l4h_vcpu *l4h_this_vcpu(void)
{
	return &l4h_vcpus[0];
}

int l4h_this_vcpu_id(void)
{
	return 0;
}

void l4h_deliver_events(int timer, unsigned long ipi, unsigned long *events)
{
	(void)timer;
	(void)ipi;
	(void)events;
}

static seL4_Word seL4_GetMR(int i)
{
	return mr[i];
}

static void seL4_SetMR(int i, seL4_Word w)
{
	mr[i] = w;
}

static seL4_MessageInfo_t seL4_MessageInfo_new(seL4_Word label, seL4_Word caps, seL4_Word extra,
					       seL4_Word length)
{
	(void)caps;
	(void)extra;
	return (seL4_MessageInfo_t){ label, length };
}

static seL4_Word seL4_MessageInfo_get_label(seL4_MessageInfo_t info)
{
	return info.label;
}

static void seL4_Poll(seL4_Word cap, seL4_Word *b)
{
	assert(cap == l4h_this_vcpu()->ntfn);
	*b = ntfn;
	ntfn = 0;
}

static void seL4_Wait(seL4_Word cap, seL4_Word *b)
{
	assert(ntfn);
	seL4_Poll(cap, b);
}

static void seL4_Signal(seL4_Word cap)
{
	assert(cap == L4H_CPTR(L4H_SLOT_VCPU(0) + L4H_VCPU_IPI));
	ntfn |= L4H_BADGE_IPI;
	self_signals++;
}

/* What the endpoint has without blocking: the bound notification first. */
static seL4_MessageInfo_t seL4_NBRecv(seL4_Word ep, seL4_Word *badge, seL4_Word reply)
{
	(void)ep;
	(void)reply;
	if (ntfn) {
		*badge = ntfn;
		ntfn = 0;
		return seL4_MessageInfo_new(0, 0, 0, 0);
	}
	if (fault_queued) {
		fault_queued = 0;
		*badge = task_badge;
		return seL4_MessageInfo_new(seL4_Fault_UnknownSyscall, 0, 0, 0);
	}
	*badge = 0;
	return seL4_MessageInfo_new(0, 0, 0, 0);
}

/* The context here never stops by itself: only a signal ends its run.  A
 * vCPU that blocks with nothing on the notification never runs again. */
static seL4_MessageInfo_t seL4_Recv(seL4_Word ep, seL4_Word *badge, seL4_Word reply)
{
	seL4_MessageInfo_t info = seL4_NBRecv(ep, badge, reply);

	if (!*badge) {
		printf("PROVIDER: the vCPU blocked to run user code with collected events %#lx pending\n",
		       (unsigned long)l4h_this_vcpu()->ntfn_pending);
		exit(1);
	}
	return info;
}

static seL4_MessageInfo_t seL4_ReplyRecv(seL4_Word ep, seL4_MessageInfo_t info, seL4_Word *badge,
					 seL4_Word reply)
{
	(void)info;
	return seL4_Recv(ep, badge, reply);
}

static void seL4_Yield(void)
{
	abort();
}

/* Calls on the context's objects succeed and change nothing here. */
static int tcb_call(seL4_Word tcb, ...)
{
	return tcb ? 0 : seL4_IllegalOperation;
}

static int seL4_TCB_ReadRegisters(seL4_Word tcb, int suspend, int flags, int n, seL4_UserContext *c)
{
	memset(c, 0, sizeof(*c));
	return tcb_call(tcb, suspend, flags, n);
}

#define seL4_TCB_SetTimer(tcb, deadline, reason) ((void)0)
#define seL4_TCB_WriteRegisters(tcb, resume, flags, n, ctx) tcb_call(tcb, resume, flags, n, ctx)
#define seL4_TCB_SetSchedParams(tcb, auth, mcp, prio, sc, ep) tcb_call(tcb, auth, mcp, prio, sc, ep)
#define seL4_SchedContext_UnbindObject(sc, tcb) tcb_call(tcb, sc)
#define seL4_TCB_ReadFPU(tcb, frame, offset) tcb_call(tcb, frame, offset)
#define seL4_TCB_WriteFPU(tcb, frame, offset) tcb_call(tcb, frame, offset)
#include "../guest/provider/events.c"
#include "../guest/provider/user.c"

static struct l4h_uctx fresh_context(void)
{
	struct l4h_uctx u = { .tcb = 1, .reply = 2, .fault_ep = 3, .sc_vcpu = -1,
			      .state = L4H_UCTX_FRESH, .badge = task_badge, .regs_valid = 1 };

	return u;
}

int main(void)
{
	struct l4h_vcpu *v = l4h_this_vcpu();
	unsigned long gp[32] = { 0 };
	unsigned char lock = 1;
	struct l4h_uctx u;

	task_badge = L4H_EP_BADGE_TASK | 7;
	v->evt = &page;
	v->ntfn = 9;

	/* Nothing collected: a run ends with the context's own stop, and the
	 * vCPU does not signal itself. */
	u = fresh_context();
	fault_queued = 1;
	assert(l4h_user_run(&u, gp, 0) == L4H_STOP_SYSCALL);
	assert(!self_signals && !v->ntfn_pending);

	/* An event and the context's syscall arrive together.  The stop is
	 * the syscall; the event is collected and the notification is empty. */
	ntfn = L4H_BADGE_TIMER;
	fault_queued = 1;
	assert(l4h_user_run(&u, gp, 0) == L4H_STOP_SYSCALL);
	assert(v->ntfn_pending == L4H_BADGE_TIMER && !ntfn);
	/* A caller that keeps interrupts off (FKI's foreign kernel) answers
	 * the syscall and runs the context again with no delivery in between.
	 * The collected event must end that run. */
	assert(l4h_user_run(&u, gp, 0) == L4H_STOP_INTERRUPT);
	assert(v->ntfn_pending & L4H_BADGE_TIMER);

	/* A spinlock wait with interrupts off takes an IPI off the
	 * notification.  The next run must end for it too. */
	v->ntfn_pending = 0;
	v->irqs_enabled = 0;
	ntfn = L4H_BADGE_IPI;
	l4h_pv_wait(&lock, 1);
	assert(v->ntfn_pending == L4H_BADGE_IPI && !ntfn);
	assert(l4h_user_run(&u, gp, 0) == L4H_STOP_INTERRUPT);

	puts("PROVIDER: collected events end the next user run PASS");
}
