// SPDX-License-Identifier: GPL-2.0-only
/* Run the kernel IRQ reporter with a quiet console and a controlled stack. */
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

struct pt_regs { unsigned long ip; };
struct task_struct { struct { struct pt_regs *segv_regs; } thread; };
static struct task_struct task;
#define current (&task)
#define DEFINE_PER_CPU(type, name) type name[2]
#define raw_cpu_ptr(ptr) (&(*(ptr))[0])
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))

struct stacktrace_ops { void (*address)(void *, unsigned long, int); };
static unsigned int walks, lookups;
static bool symbols;
#define KSYM_NAME_LEN 64
static int lookup_symbol_name(unsigned long address, char *name)
{
	lookups++;
	if (!symbols || !address)
		return -1;
	strcpy(name, "test_symbol");
	return 0;
}

static void dump_trace(struct task_struct *t, const struct stacktrace_ops *ops, void *data)
{
	assert(t == current);
	walks++;
	for (unsigned long i = 0; i < 32; i++)
		ops->address(data, i, i & 1);
}

static void report(const char *text);
#define pr_info(...) do { if (0) pr_err(__VA_ARGS__); } while (0)
#define pr_err(...) do { \
	char text[128]; \
	snprintf(text, sizeof(text), __VA_ARGS__); \
	report(text); \
} while (0)
#include "irq-trace.inc"

static unsigned int lines, frames, uncertain;
static void report(const char *text)
{
	/* Re-enter on the first message. The nested report must also consume
	 * the placeholder, without logging or starting another walk. */
	if (++lines == 1)
		assert(l4h_show_kernel_irq_regs(&kernel_irq_regs[0]));
	if (strstr(text, "test_symbol")) {
		frames++;
		if (strstr(text, "? test_symbol"))
			uncertain++;
	}
}

int main(void)
{
	struct pt_regs user = { .ip = 0 };
	assert(!l4h_show_kernel_irq_regs(&user));
	assert(!l4h_show_kernel_irq_regs(&kernel_irq_regs[1]));
	assert(!lines && !walks);

	symbols = true;
	assert(l4h_show_kernel_irq_regs(&kernel_irq_regs[0]));
	assert(walks == 1 && lookups == 17); /* first address unresolved */
	assert(lines == 17 && frames == 16 && uncertain == 8);

	/* An empty trace still has a header and a fallback at error level. */
	symbols = false;
	lines = frames = 0;
	assert(l4h_show_kernel_irq_regs(&kernel_irq_regs[0]));
	assert(walks == 2 && lines == 2 && !frames);
	current->thread.segv_regs = &user;
	lines = 0;
	assert(l4h_show_kernel_irq_regs(&kernel_irq_regs[0]));
	assert(walks == 2 && lines == 2 && !frames);
	return 0;
}
