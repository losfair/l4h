/* SPDX-License-Identifier: GPL-2.0-only */
/* Shared between fki's own files (not part of the interface in fki.h). */
#ifndef FKI_INTERNAL_H
#define FKI_INTERNAL_H

#include <linux/types.h>

/* Set once fki_init() succeeds (requires fki.enable=1); cleared on exit. */
extern bool fki_initialized;

/* Run fn(arg) where Linux may run it (a Linux-compliant stack), keeping the caller's exception mask. */
void fki_linux_runs_ext(void (*fn)(void *), void *arg);

/* Architecture backend hooks (fki_l4h.c). */
int fki_arch_init(void);
void fki_arch_exit(void);
void fki_arch_linux_runs(void (*fn)(void *), void *arg);
void fki_fpsimd_forget(void);

int fki_cpu_map(int cpu);
int fki_hostcall_init(void);
void fki_hostcall_exit(void);
int fki_chan_init(void);
void fki_chan_exit(void);
/* Raise host events (fki.h: FKI_EVENT_*), from any Linux context. */
void fki_event_raise(unsigned int events);
#endif
