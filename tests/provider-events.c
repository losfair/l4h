/* SPDX-License-Identifier: GPL-2.0 */
/* The real event collector and dispatcher, with a sticky notification. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <l4h/guest.h>

#define L4H_PROVIDER_PRIVATE_H
typedef unsigned long seL4_Word;
struct l4h_vcpu l4h_vcpus[L4H_MAX_VCPUS];
unsigned long long l4h_tsc_hz;
static struct l4h_event_page page;
static seL4_Word badge;
static int delivered, wait_for_lock;

struct l4h_vcpu *l4h_this_vcpu(void)
{
	return &l4h_vcpus[0];
}

static void seL4_Poll(seL4_Word cap, seL4_Word *b)
{
	assert(cap == l4h_this_vcpu()->ntfn);
	*b = badge;
	badge = 0;
}

static void seL4_Wait(seL4_Word cap, seL4_Word *b)
{
	assert(badge);
	seL4_Poll(cap, b);
}

static void seL4_Signal(seL4_Word cap)
{
	assert(cap == L4H_CPTR(L4H_SLOT_VCPU(0) + L4H_VCPU_IPI));
	badge |= L4H_BADGE_IPI;
}

#define seL4_TCB_SetTimer(tcb, deadline, reason) ((void)0)
#include "../guest/provider/events.c"

static void raise_device(void)
{
	page.pending[0] |= 1;
	badge |= L4H_BADGE_EVENT;
}

void l4h_deliver_events(int timer, unsigned long ipi, unsigned long *events)
{
	unsigned char lock = 0;

	assert(!timer && !ipi && events[0] == 1);
	if (++delivered == 1) {
		/* New work before irq_exit, then a spinlock wait that takes
		 * the notification without delivering events recursively. */
		raise_device();
		if (wait_for_lock) {
			l4h_pv_wait(&lock, 0);
			assert(!badge);
		}
	}
}

int main(void)
{
	struct l4h_vcpu *v = l4h_this_vcpu();

	v->evt = &page;
	v->irqs_enabled = 1;
	for (wait_for_lock = 0; wait_for_lock <= 1; wait_for_lock++) {
		seL4_Word word;

		delivered = 0;
		raise_device();
		l4h_poll_events();
		assert(delivered == 1);
		/* A user run can now block without another poll. */
		seL4_Wait(v->ntfn, &word);
		v->ntfn_pending |= word;
		l4h_dispatch_pending();
		assert(delivered == 2 && !badge && !l4h_events_pending());
	}
	puts("PROVIDER: bounded dispatch and wakeup PASS");
}
