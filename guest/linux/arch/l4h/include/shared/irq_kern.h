/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __IRQ_KERN_H__
#define __IRQ_KERN_H__

#include <linux/interrupt.h>
#include <asm/ptrace.h>

/* Linux IRQ number of l4h event line `event` (from struct l4h_dev_desc). */
int l4h_event_irq(unsigned int event);

/* True only for the current CPU's synthetic kernel interrupt frame. */
bool l4h_is_kernel_irq_regs(const struct pt_regs *regs);

/* Return true if the synthetic frame was handled, including recursion. */
bool l4h_show_kernel_irq_regs(const struct pt_regs *regs);

/* The event owner keeps this route until it clears the IRQ chip data. */
struct l4h_irq_route {
	int (*set_affinity)(void *data, unsigned int cpu);
	void *data;
};

#endif
