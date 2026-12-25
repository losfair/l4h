// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2001 - 2007 Jeff Dike (jdike@{addtoit,linux.intel}.com)
 * Copyright (C) 2013 Richard Weinberger <richrd@nod.at>
 */

#include <linux/kallsyms.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/sched.h>
#include <linux/sched/debug.h>
#include <linux/sched/task_stack.h>

#include <asm/stacktrace.h>
#include <irq_kern.h>
#include <os.h>

static DEFINE_PER_CPU(bool, showing_irq_trace);

static void print_irq_frame(void *data, unsigned long address, int reliable)
{
	unsigned int *printed = data;
	char name[KSYM_NAME_LEN];

	if (*printed >= 16 || lookup_symbol_name(address, name))
		return;
	pr_err("  %s%s\n", reliable ? "" : "? ", name);
	(*printed)++;
}

/* The watchdog passes get_irq_regs() here. A kernel poll has no saved
 * registers. Report the live handler stack at error level so that quiet
 * consoles show it with the soft lockup warning. Skip unresolved addresses.
 */
bool l4h_show_kernel_irq_regs(const struct pt_regs *regs)
{
	static const struct stacktrace_ops ops = { .address = print_irq_frame };
	bool *busy;
	unsigned int printed = 0;

	if (!l4h_is_kernel_irq_regs(regs))
		return false;

	busy = raw_cpu_ptr(&showing_irq_trace);
	if (READ_ONCE(*busy))
		return true;
	WRITE_ONCE(*busy, true);
	pr_err("l4h: no saved kernel IRQ registers. Current handler stack:\n");
	if (!current->thread.segv_regs)
		dump_trace(current, &ops, &printed);
	if (!printed)
		pr_err("  unavailable\n");
	WRITE_ONCE(*busy, false);
	return true;
}

static void _print_addr(void *data, unsigned long address, int reliable)
{
	const char *loglvl = data;

	printk("%s [<%08lx>] %s%pS\n", loglvl, address, reliable ? "" : "? ",
		(void *)address);
}

static const struct stacktrace_ops stackops = {
	.address = _print_addr
};

void show_stack(struct task_struct *task, unsigned long *stack,
		       const char *loglvl)
{
	struct pt_regs *segv_regs = current->thread.segv_regs;
	int i;

	if (!stack)
		stack = get_stack_pointer(task, segv_regs);

	printk("%sStack:\n", loglvl);
	for (i = 0; i < 3 * STACKSLOTS_PER_LINE; i++) {
		if (kstack_end(stack))
			break;
		if (i && ((i % STACKSLOTS_PER_LINE) == 0))
			pr_cont("\n");
		pr_cont(" %08lx", READ_ONCE_NOCHECK(*stack));
		stack++;
	}

	printk("%sCall Trace:\n", loglvl);
	dump_trace(task ?: current, &stackops, (void *)loglvl);
}
