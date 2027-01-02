// SPDX-License-Identifier: GPL-2.0-only
/*
 * /dev/kvm in an l4h guest (tests/run-kvmtest.sh, DESIGN.md §5.10): small
 * VMs that run real-mode and long-mode code, with port I/O, MMIO, EPT
 * faults on all their memory, long runs that seL4 preempts, and VMs made
 * and destroyed in a row.  Prints KVMTEST: PASS or KVMTEST: FAIL.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <fcntl.h>
#include <linux/kvm.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#define MEM_SIZE (64ul << 20)

/* Guest code, assembled here and copied to guest address 0x1000. */
extern const char rm_start[], rm_end[], lm_start[], lm_end[], probe_start[], probe_end[];
extern const char fpu_start[], fpu_end[], xcr0_start[], xcr0_end[], smap_start[], smap_end[];
extern const char state_start[], state_end[], rdpmc_start[], rdpmc_end[];
extern const char nmiss_start[], nmiss_ud[], nmiss_nmi[], nmiss_end[];
extern const char tpr_start[], tpr_end[], vintr_start[], vintr_ok[], vintr_v0[], vintr_end[];
extern const char vintr_gp[];
extern const char notify_start[], notify_spin[], notify_end[];
extern const char hv_start[], hv_end[];
__asm__(".pushsection .rodata\n"
	/* Real mode: "OK" to port 0x3f8, then hlt. */
	".code16\n"
	"rm_start:\n"
	"  mov $0x3f8, %dx\n"
	"  mov $'O', %al\n"
	"  out %al, %dx\n"
	"  mov $'K', %al\n"
	"  out %al, %dx\n"
	"  hlt\n"
	"rm_end:\n"
	".code64\n"
	/* Long mode: rdi = bytes of memory from 2 MiB to fill and sum,
	 * rsi = spin iterations.  The sum goes to port 0x10 and to an MMIO
	 * write to 0xd0000000 (from r8), CPUID's vendor to r9, then hlt. */
	"lm_start:\n"
	"  mov $0x200000, %rbx\n"
	"  mov %rdi, %rcx\n"
	"  shr $3, %rcx\n"
	"  xor %rax, %rax\n"
	"  test %rcx, %rcx\n"
	"  jz 4f\n"
	"1: mov %rbx, (%rbx)\n"
	"  add (%rbx), %rax\n"
	"  add $8, %rbx\n"
	"  dec %rcx\n"
	"  jnz 1b\n"
	"4: mov %rsi, %rcx\n"
	"  test %rcx, %rcx\n"
	"  jz 3f\n"
	"2: dec %rcx\n"
	"  jnz 2b\n"
	"3: mov %eax, %edx\n"
	"  shr $32, %rax\n"
	"  xor %edx, %eax\n"
	"  mov %eax, %r8d\n"
	"  mov $0x10, %dx\n"
	"  out %eax, %dx\n"
	"  xor %eax, %eax\n"
	"  cpuid\n"
	"  mov %ebx, %r9d\n"
	"  mov $0xd0000000, %rbx\n"
	"  mov %r8d, (%rbx)\n"
	"  hlt\n"
	"lm_end:\n"
	/* Read the word at rdi and OUT it to port 0x20, over and over; with
	 * rsi set, write rsi there first each time.  Each OUT stops it in
	 * userspace, where the test changes the memory behind it. */
	"probe_start:\n"
	"1: test %rsi, %rsi\n"
	"  jz 2f\n"
	"  mov %esi, (%rdi)\n"
	"2: mov (%rdi), %eax\n"
	"  mov $0x20, %dx\n"
	"  out %eax, %dx\n"
	"  jmp 1b\n"
	"probe_end:\n"
	/* rdi CPUID exits, each handled in the kernel, adding 1 to xmm8 in
	 * between; then xmm8 to port 0x30.  The count survives only if the
	 * guest's vector registers follow the task when it migrates. */
	"fpu_start:\n"
	"  pxor %xmm8, %xmm8\n"
	"  mov $1, %eax\n"
	"  movq %rax, %xmm9\n"
	"  mov %rdi, %r12\n"
	"1: xor %eax, %eax\n"
	"  cpuid\n"
	"  paddq %xmm9, %xmm8\n"
	"  dec %r12\n"
	"  jnz 1b\n"
	"  movq %xmm8, %rax\n"
	"  mov $0x30, %dx\n"
	"  out %eax, %dx\n"
	"  hlt\n"
	"fpu_end:\n"
	/* CPUID's OSXSAVE bit with CR4.OSXSAVE set (port 0x42) and clear
	 * (0x43); then XSETBV(3) and XGETBV (0x40), CPUID 0xD.0's XSAVE size
	 * (0x41), and an XSAVE of everything to 0x40000. */
	"xcr0_start:\n"
	"  mov %cr4, %rax\n"
	"  or $0x40000, %rax\n"
	"  mov %rax, %cr4\n"
	"  mov $1, %eax\n"
	"  cpuid\n"
	"  mov %ecx, %eax\n"
	"  mov $0x42, %dx\n"
	"  out %eax, %dx\n"
	"  mov %cr4, %rax\n"
	"  and $~0x40000, %rax\n"
	"  mov %rax, %cr4\n"
	"  mov $1, %eax\n"
	"  cpuid\n"
	"  mov %ecx, %eax\n"
	"  mov $0x43, %dx\n"
	"  out %eax, %dx\n"
	"  mov %cr4, %rax\n"
	"  or $0x40000, %rax\n"
	"  mov %rax, %cr4\n"
	"  xor %ecx, %ecx\n"
	"  xor %edx, %edx\n"
	"  mov $3, %eax\n"
	"  xsetbv\n"
	"  xor %ecx, %ecx\n"
	"  xgetbv\n"
	"  mov $0x40, %dx\n"
	"  out %eax, %dx\n"
	"  mov $0xd, %eax\n"
	"  xor %ecx, %ecx\n"
	"  cpuid\n"
	"  mov %ebx, %eax\n"
	"  mov $0x41, %dx\n"
	"  out %eax, %dx\n"
	"  mov $-1, %eax\n"
	"  mov $-1, %edx\n"
	"  mov $0x40000, %rbx\n"
	"  xsave (%rbx)\n"
	"  hlt\n"
	"xcr0_end:\n"
	/* 32-bit protected mode with SMAP set before paging: turn paging on,
	 * then read a user page in ring 0, which must fault. */
	".code32\n"
	"smap_start:\n"
	"  mov %cr0, %eax\n"
	"  or $0x80000000, %eax\n"
	"  mov %eax, %cr0\n"
	"  jmp 1f\n"
	"1: mov 0x400000, %eax\n"
	"  mov $0x50, %dx\n"
	"  out %eax, %dx\n"
	"  hlt\n"
	"smap_end:\n"
	".code64\n"
	/* Store what the CPU has of IDTR (at 0x3000) and CR4 (at 0x3010),
	 * then OUT to port 0x40, over and over. */
	"state_start:\n"
	"1: sidt 0x3000\n"
	"  mov %cr4, %rax\n"
	"  mov %rax, 0x3010\n"
	"  mov $0x40, %dx\n"
	"  out %al, %dx\n"
	"  jmp 1b\n"
	"state_end:\n"
	/* RDPMC of counter 0, then its low half to port 0x40. */
	"rdpmc_start:\n"
	"  xor %ecx, %ecx\n"
	"  rdpmc\n"
	"  mov $0x40, %dx\n"
	"  out %eax, %dx\n"
	"  hlt\n"
	"rdpmc_end:\n"
	/* UD2, whose #UD handler sends the RFLAGS in its frame to port 0x40;
	 * the NMI handler only returns. */
	"nmiss_start:\n"
	"  ud2\n"
	"nmiss_ud:\n"
	"  mov 16(%rsp), %rax\n"
	"  mov $0x40, %dx\n"
	"  out %eax, %dx\n"
	"  hlt\n"
	"nmiss_nmi:\n"
	"  iretq\n"
	"nmiss_end:\n"
	/* Raise CR8, lower it, hlt. */
	"tpr_start:\n"
	"  mov $8, %eax\n"
	"  mov %rax, %cr8\n"
	"  xor %eax, %eax\n"
	"  mov %rax, %cr8\n"
	"  hlt\n"
	"tpr_end:\n"
	/* UD2 with no IDT shuts down. After reset the normal path writes port
	 * 0x40, vector 0 writes port 0x41, and #GP writes its error to 0x42. */
	"vintr_start:\n"
	"  ud2\n"
	"vintr_ok:\n"
	"  mov $0x40, %dx\n"
	"  out %al, %dx\n"
	"  hlt\n"
	"vintr_v0:\n"
	"  mov $0x41, %dx\n"
	"  out %al, %dx\n"
	"  hlt\n"
	"vintr_gp:\n"
	"  mov (%rsp), %eax\n"
	"  out %eax, $0x42\n"
	"  hlt\n"
	"vintr_end:\n"
	/* Stop in userspace once, then change R15 and CF without a VM exit. */
	"notify_start:\n"
	"  out %al, $0x40\n"
	"  mov %rdi, %r15\n"
	"  stc\n"
	"notify_spin:\n"
	"  jmp notify_spin\n"
	"notify_end:\n"
	/* Exercise Hyper-V MSRs, hypercall page and Reference TSC page.
	 * Results go to 0x50000: vp_index (+0), spin-wait status (+8),
	 * flush-va status (+16), time_ref t0 (+24), time_ref t1 (+32),
	 * rdtsc (+40).  Hypercall page at 0x51000, Reference TSC at 0x52000. */
	"hv_start:\n"
	"  mov $0x40000002, %ecx\n"	/* HV_X64_MSR_VP_INDEX */
	"  rdmsr\n"
	"  shl $32, %rdx\n"
	"  or %rdx, %rax\n"
	"  mov %rax, 0x50000\n"
	"  mov $0x40000000, %ecx\n"	/* HV_X64_MSR_GUEST_OS_ID */
	"  xor %eax, %eax\n"
	"  mov $0x00010000, %edx\n"
	"  wrmsr\n"
	"  mov $0x40000001, %ecx\n"	/* HV_X64_MSR_HYPERCALL */
	"  mov $0x51001, %eax\n"
	"  xor %edx, %edx\n"
	"  wrmsr\n"
	"  mov $0x00010008, %ecx\n"	/* fast HVCALL_NOTIFY_LONG_SPIN_WAIT */
	"  xor %edx, %edx\n"
	"  xor %r8d, %r8d\n"
	"  mov $0x51000, %rax\n"
	"  call *%rax\n"
	"  mov %rax, 0x50008\n"
	"  movabs $0x0000000100010003, %rcx\n"	/* fast HVCALL_FLUSH_VIRTUAL_ADDRESS_LIST, rep=1 */
	"  xor %edx, %edx\n"
	"  xor %r8d, %r8d\n"
	"  mov $0x20, %rax\n"		/* processor_mask = BIT(vp_index=5) */
	"  movq %rax, %xmm0\n"
	"  mov $0x50003, %rax\n"	/* 4 pages at 0x50000..0x53fff */
	"  movq %rax, %xmm1\n"
	"  punpcklqdq %xmm1, %xmm0\n"
	"  mov $0x51000, %rax\n"
	"  call *%rax\n"
	"  mov %rax, 0x50010\n"
	"  mov $0x40000021, %ecx\n"	/* HV_X64_MSR_REFERENCE_TSC */
	"  mov $0x52001, %eax\n"
	"  xor %edx, %edx\n"
	"  wrmsr\n"
	"  mov $0x40000020, %ecx\n"	/* HV_X64_MSR_TIME_REF_COUNT */
	"  rdmsr\n"
	"  shl $32, %rdx\n"
	"  or %rdx, %rax\n"
	"  mov %rax, 0x50018\n"
	"  mov $100000, %ecx\n"
	"1: pause\n"
	"  dec %ecx\n"
	"  jnz 1b\n"
	"  mov $0x40000020, %ecx\n"
	"  rdmsr\n"
	"  shl $32, %rdx\n"
	"  or %rdx, %rax\n"
	"  mov %rax, 0x50020\n"
	"  rdtsc\n"
	"  shl $32, %rdx\n"
	"  or %rdx, %rax\n"
	"  mov %rax, 0x50028\n"
	"  hlt\n"
	"hv_end:\n"
	".popsection\n");

static int failures;

#define CHECK(cond, ...) do {						\
		if (!(cond)) {						\
			printf("KVMTEST: check failed: " __VA_ARGS__);	\
			printf(" (%s:%d, errno %d)\n", __FILE__, __LINE__, errno); \
			failures++;					\
			return -1;					\
		}							\
	} while (0)

struct vm {
	int kvm, fd, vcpu;
	struct kvm_run *run;
	int run_size;
	uint8_t *mem;
};

static int vm_create(struct vm *vm, int kvm)
{
	struct kvm_userspace_memory_region r = { .slot = 0, .memory_size = MEM_SIZE };
	int size;

	vm->kvm = kvm;
	vm->fd = ioctl(kvm, KVM_CREATE_VM, 0);
	CHECK(vm->fd >= 0, "KVM_CREATE_VM");
	vm->mem = mmap(NULL, MEM_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(vm->mem != MAP_FAILED, "mmap");
	madvise(vm->mem, MEM_SIZE, MADV_HUGEPAGE);
	r.userspace_addr = (uintptr_t)vm->mem;
	CHECK(ioctl(vm->fd, KVM_SET_USER_MEMORY_REGION, &r) == 0, "KVM_SET_USER_MEMORY_REGION");
	vm->vcpu = ioctl(vm->fd, KVM_CREATE_VCPU, 0);
	CHECK(vm->vcpu >= 0, "KVM_CREATE_VCPU");
	/* The guest's CPUID decides which CR4 and EFER bits it may set. */
	{
		struct {
			struct kvm_cpuid2 c;
			struct kvm_cpuid_entry2 e[100];
		} cpuid = { .c.nent = 100 };

		CHECK(ioctl(kvm, KVM_GET_SUPPORTED_CPUID, &cpuid) == 0, "KVM_GET_SUPPORTED_CPUID");
		CHECK(ioctl(vm->vcpu, KVM_SET_CPUID2, &cpuid) == 0, "KVM_SET_CPUID2");
	}
	size = ioctl(kvm, KVM_GET_VCPU_MMAP_SIZE, 0);
	CHECK(size > 0, "KVM_GET_VCPU_MMAP_SIZE");
	vm->run_size = size;
	vm->run = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, vm->vcpu, 0);
	CHECK(vm->run != MAP_FAILED, "mmap kvm_run");
	return 0;
}

/* The kvm_run mapping holds the vCPU, and the vCPU the VM. */
static void vm_destroy(struct vm *vm)
{
	munmap(vm->run, vm->run_size);
	close(vm->vcpu);
	close(vm->fd);
	munmap(vm->mem, MEM_SIZE);
}

static int real_mode(int kvm)
{
	struct kvm_sregs sregs;
	struct kvm_regs regs = { .rip = 0x1000, .rflags = 2 };
	char out[8];
	int n = 0;
	struct vm vm;

	if (vm_create(&vm, kvm))
		return -1;
	memcpy(vm.mem + 0x1000, rm_start, rm_end - rm_start);
	CHECK(ioctl(vm.vcpu, KVM_GET_SREGS, &sregs) == 0, "KVM_GET_SREGS");
	sregs.cs.selector = 0;
	sregs.cs.base = 0;
	CHECK(ioctl(vm.vcpu, KVM_SET_SREGS, &sregs) == 0, "KVM_SET_SREGS");
	CHECK(ioctl(vm.vcpu, KVM_SET_REGS, &regs) == 0, "KVM_SET_REGS");
	for (;;) {
		CHECK(ioctl(vm.vcpu, KVM_RUN, 0) == 0, "KVM_RUN");
		if (vm.run->exit_reason == KVM_EXIT_IO && vm.run->io.port == 0x3f8 && n < 7) {
			out[n++] = *((char *)vm.run + vm.run->io.data_offset);
			continue;
		}
		break;
	}
	out[n] = 0;
	CHECK(vm.run->exit_reason == KVM_EXIT_HLT, "real mode: exit %u, wanted HLT",
	      vm.run->exit_reason);
	CHECK(!strcmp(out, "OK"), "real mode: wrote \"%s\"", out);
	vm_destroy(&vm);
	printf("KVMTEST: real mode ok\n");
	return 0;
}

static void seg64(struct kvm_segment *s, int code)
{
	memset(s, 0, sizeof(*s));
	s->selector = code ? 8 : 16;
	s->limit = 0xffffffff;
	s->type = code ? 11 : 3;
	s->present = 1;
	s->s = 1;
	s->l = code;
	s->db = !code;
	s->g = 1;
}

/* Long mode at 0x1000 running [code, end), with rdi and rsi set; the first
 * 4 GiB identity-mapped with 2 MiB pages. */
static int enter_long_mode(struct vm *vm, const char *code, const char *end,
			   uint64_t rdi, uint64_t rsi)
{
	struct kvm_sregs sregs;
	struct kvm_regs regs;
	uint64_t *pml4, *pdpt, *pd, i;

	memcpy(vm->mem + 0x1000, code, end - code);
	pml4 = (uint64_t *)(vm->mem + 0x10000);
	pdpt = (uint64_t *)(vm->mem + 0x11000);
	pd = (uint64_t *)(vm->mem + 0x12000);
	pml4[0] = 0x11000 | 3;
	pdpt[0] = 0x12000 | 3;
	pdpt[3] = 0x13000 | 3;		/* 3-4 GiB, for the MMIO address */
	for (i = 0; i < 512; i++) {
		pd[i] = (i << 21) | 0x83;
		((uint64_t *)(vm->mem + 0x13000))[i] = (0xc0000000ul + (i << 21)) | 0x83;
	}
	CHECK(ioctl(vm->vcpu, KVM_GET_SREGS, &sregs) == 0, "KVM_GET_SREGS");
	sregs.cr3 = 0x10000;
	sregs.cr4 = (1 << 5) | (1 << 9) | (1 << 10);	/* PAE, OSFXSR, OSXMMEXCPT */
	sregs.cr0 = 0x80000011;		/* PG, ET, PE */
	sregs.efer = 0x500;		/* LME, LMA */
	seg64(&sregs.cs, 1);
	seg64(&sregs.ds, 0);
	sregs.es = sregs.fs = sregs.gs = sregs.ss = sregs.ds;
	CHECK(ioctl(vm->vcpu, KVM_SET_SREGS, &sregs) == 0, "KVM_SET_SREGS");
	memset(&regs, 0, sizeof(regs));
	regs.rip = 0x1000;
	regs.rflags = 2;
	regs.rdi = rdi;
	regs.rsi = rsi;
	CHECK(ioctl(vm->vcpu, KVM_SET_REGS, &regs) == 0, "KVM_SET_REGS");
	return 0;
}

/* EBX of CPUID leaf 0: "Genu" or "Auth". */
static uint32_t host_vendor(void)
{
	uint32_t a = 0, b, c, d;

	__asm__ volatile("cpuid" : "+a"(a), "=b"(b), "=c"(c), "=d"(d));
	return b;
}

/* Fill `fill` bytes and spin `spin` times in long mode. */
static int long_mode(int kvm, uint64_t fill, uint64_t spin, const char *what)
{
	struct kvm_regs regs;
	uint64_t sum = 0, i;
	uint32_t port_val = 0, mmio_val = 0;
	struct timespec t0, t1;
	int got_mmio = 0;
	struct vm vm;

	if (vm_create(&vm, kvm))
		return -1;
	if (enter_long_mode(&vm, lm_start, lm_end, fill, spin))
		return -1;

	clock_gettime(CLOCK_MONOTONIC, &t0);
	for (;;) {
		CHECK(ioctl(vm.vcpu, KVM_RUN, 0) == 0, "KVM_RUN");
		if (vm.run->exit_reason == KVM_EXIT_IO && vm.run->io.port == 0x10) {
			port_val = *(uint32_t *)((char *)vm.run + vm.run->io.data_offset);
			continue;
		}
		if (vm.run->exit_reason == KVM_EXIT_MMIO && vm.run->mmio.phys_addr == 0xd0000000 &&
		    vm.run->mmio.is_write) {
			memcpy(&mmio_val, vm.run->mmio.data, 4);
			got_mmio = 1;
			continue;
		}
		break;
	}
	clock_gettime(CLOCK_MONOTONIC, &t1);
	CHECK(vm.run->exit_reason == KVM_EXIT_HLT, "%s: exit %u, wanted HLT", what,
	      vm.run->exit_reason);
	for (i = 0; i < fill / 8; i++) {
		uint64_t a = 0x200000 + i * 8;

		CHECK(((uint64_t *)vm.mem)[a / 8] == a, "%s: memory at %lx", what, a);
		sum += a;
	}
	sum = (uint32_t)sum ^ (uint32_t)(sum >> 32);
	CHECK(port_val == sum, "%s: port sum %x, wanted %lx", what, port_val, sum);
	CHECK(got_mmio && mmio_val == sum, "%s: MMIO write %d %x", what, got_mmio, mmio_val);
	CHECK(ioctl(vm.vcpu, KVM_GET_REGS, &regs) == 0, "KVM_GET_REGS");
	/* rbx of the emulated CPUID went into the guest: the host's vendor
	 * (KVM_GET_SUPPORTED_CPUID). */
	CHECK(regs.rbx == 0xd0000000 && regs.r8 == sum && regs.r9 == host_vendor(),
	      "%s: registers after exit: rbx %llx r8 %llx r9 %llx", what, regs.rbx, regs.r8, regs.r9);
	vm_destroy(&vm);
	printf("KVMTEST: %s ok (%.3f s)\n", what,
	       (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) / 1e9);
	return 0;
}

#define PROBE_GPA (MEM_SIZE + (2ul << 20))

/* Run the probe to its next OUT; returns the word it read. */
static int probe_step(struct vm *vm, uint32_t *val)
{
	CHECK(ioctl(vm->vcpu, KVM_RUN, 0) == 0, "KVM_RUN");
	CHECK(vm->run->exit_reason == KVM_EXIT_IO && vm->run->io.port == 0x20,
	      "probe: exit %u", vm->run->exit_reason);
	*val = *(uint32_t *)((char *)vm->run + vm->run->io.data_offset);
	return 0;
}

static int set_slot1(struct vm *vm, void *mem, uint64_t size, uint32_t flags)
{
	struct kvm_userspace_memory_region r = {
		.slot = 1, .flags = flags, .guest_phys_addr = PROBE_GPA,
		.memory_size = size, .userspace_addr = (uintptr_t)mem,
	};

	CHECK(ioctl(vm->fd, KVM_SET_USER_MEMORY_REGION, &r) == 0, "slot 1 (size %lx)", size);
	return 0;
}

/*
 * A memslot replaced by another at the same address: the guest, which
 * flushes nothing, must see the new memory at once.  An EPT translation of
 * the old frame left in a TLB would let it keep the frame after KVM gave
 * it back.
 */
static int slot_replace(int kvm)
{
	uint32_t *a = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	uint32_t *b = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	uint32_t val;
	struct vm vm;
	int round;

	if (vm_create(&vm, kvm) || enter_long_mode(&vm, probe_start, probe_end, PROBE_GPA, 0))
		return -1;
	a[0] = 0x11111111;
	b[0] = 0x22222222;
	for (round = 0; round < 4; round++) {
		uint32_t *cur = round & 1 ? b : a;

		if (set_slot1(&vm, cur, 4096, 0) || probe_step(&vm, &val) || probe_step(&vm, &val))
			return -1;
		CHECK(val == cur[0], "slot replace %d: guest read %x, slot holds %x", round, val, cur[0]);
		if (set_slot1(&vm, cur, 0, 0))
			return -1;
	}
	vm_destroy(&vm);
	munmap(a, 4096);
	munmap(b, 4096);
	printf("KVMTEST: slot replace ok\n");
	return 0;
}

/*
 * Dirty logging write-protects a page again each time the log is read: a
 * write after that must fault and be logged, which a writable translation
 * left in a TLB would let it skip.
 */
static int dirty_log(int kvm)
{
	uint32_t *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	uint64_t bitmap = 0;
	struct kvm_dirty_log log = { .slot = 1, .dirty_bitmap = &bitmap };
	uint32_t val;
	struct vm vm;
	int round;

	if (vm_create(&vm, kvm) || enter_long_mode(&vm, probe_start, probe_end, PROBE_GPA, 0x33333333))
		return -1;
	if (set_slot1(&vm, p, 4096, KVM_MEM_LOG_DIRTY_PAGES))
		return -1;
	for (round = 0; round < 4; round++) {
		if (probe_step(&vm, &val) || probe_step(&vm, &val))
			return -1;
		bitmap = 0;
		CHECK(ioctl(vm.fd, KVM_GET_DIRTY_LOG, &log) == 0, "KVM_GET_DIRTY_LOG");
		CHECK(bitmap & 1, "dirty log round %d: the guest's write was not logged", round);
	}
	vm_destroy(&vm);
	munmap(p, 4096);
	printf("KVMTEST: dirty log ok\n");
	return 0;
}

/* XCR0 is the guest's, and CPUID's dynamic bits follow it and CR4: a
 * guest that sets XCR0 to x87|SSE gets a 576-byte XSAVE area, and XSAVE
 * writes no further. */
static int xcr0(int kvm)
{
	uint32_t xgetbv = 0, size = 0, osxsave_on = 0, osxsave_off = ~0u;
	struct vm vm;
	int i;

	if (vm_create(&vm, kvm) || enter_long_mode(&vm, xcr0_start, xcr0_end, 0, 0))
		return -1;
	memset(vm.mem + 0x40000, 0xaa, 4096);
	for (;;) {
		uint32_t v;

		CHECK(ioctl(vm.vcpu, KVM_RUN, 0) == 0, "KVM_RUN");
		if (vm.run->exit_reason != KVM_EXIT_IO)
			break;
		v = *(uint32_t *)((char *)vm.run + vm.run->io.data_offset);
		switch (vm.run->io.port) {
		case 0x40: xgetbv = v; break;
		case 0x41: size = v; break;
		case 0x42: osxsave_on = v; break;
		case 0x43: osxsave_off = v; break;
		}
	}
	CHECK(vm.run->exit_reason == KVM_EXIT_HLT, "xcr0: exit %u", vm.run->exit_reason);
	CHECK(osxsave_on & (1u << 27), "xcr0: CPUID OSXSAVE clear with CR4.OSXSAVE set");
	CHECK(!(osxsave_off & (1u << 27)), "xcr0: CPUID OSXSAVE set with CR4.OSXSAVE clear");
	CHECK(xgetbv == 3, "xcr0: XGETBV %x after XSETBV(3)", xgetbv);
	CHECK(size == 576, "xcr0: CPUID 0xD reports %u bytes for x87|SSE", size);
	for (i = 576; i < 4096; i++)
		CHECK(vm.mem[0x40000 + i] == 0xaa, "xcr0: XSAVE wrote byte %d of a %u-byte area", i, size);
	vm_destroy(&vm);
	printf("KVMTEST: xcr0 ok\n");
	return 0;
}

/*
 * SMEP and SMAP set while paging is off take effect when the guest turns
 * paging on: the read of a user page must fault (and, with no IDT, end in a
 * shutdown) rather than reach port 0x50.
 */
static int smap_paging(int kvm)
{
	struct kvm_sregs sregs;
	struct kvm_regs regs = { .rip = 0x1000, .rflags = 2 };
	uint32_t *pd;
	struct vm vm;

	if (vm_create(&vm, kvm))
		return -1;
	memcpy(vm.mem + 0x1000, smap_start, smap_end - smap_start);
	pd = (uint32_t *)(vm.mem + 0x10000);
	pd[0] = 0x00000083;		/* 4 MiB, supervisor */
	pd[1] = 0x00400087;		/* 4 MiB, user */
	CHECK(ioctl(vm.vcpu, KVM_GET_SREGS, &sregs) == 0, "KVM_GET_SREGS");
	sregs.cr0 = 0x11;		/* PE, ET */
	sregs.cr3 = 0x10000;
	sregs.cr4 = (1 << 4) | (1 << 21);	/* PSE, SMAP */
	sregs.efer = 0;
	seg64(&sregs.cs, 1);
	sregs.cs.l = 0;
	sregs.cs.db = 1;
	seg64(&sregs.ds, 0);
	sregs.es = sregs.fs = sregs.gs = sregs.ss = sregs.ds;
	CHECK(ioctl(vm.vcpu, KVM_SET_SREGS, &sregs) == 0, "KVM_SET_SREGS");
	CHECK(ioctl(vm.vcpu, KVM_SET_REGS, &regs) == 0, "KVM_SET_REGS");
	CHECK(ioctl(vm.vcpu, KVM_RUN, 0) == 0, "KVM_RUN");
	CHECK(!(vm.run->exit_reason == KVM_EXIT_IO && vm.run->io.port == 0x50),
	      "smap: a ring-0 read of a user page succeeded after paging was turned on");
	CHECK(vm.run->exit_reason == KVM_EXIT_SHUTDOWN, "smap: exit %u", vm.run->exit_reason);
	vm_destroy(&vm);
	printf("KVMTEST: smap across paging ok\n");
	return 0;
}

/*
 * No 5-level paging (#213): FL4 pages with 4 levels and keeps CR4.LA57 out
 * of the CR4 a guest runs with, so a guest that set it walked 5-level tables
 * as 4-level ones.  KVM must neither offer LA57 nor take CR4.LA57.
 */
static int five_level(int kvm)
{
	struct {
		struct kvm_cpuid2 c;
		struct kvm_cpuid_entry2 e[100];
	} cpuid = { .c.nent = 100 };
	struct kvm_sregs sregs;
	uint32_t i;
	struct vm vm;

	CHECK(ioctl(kvm, KVM_GET_SUPPORTED_CPUID, &cpuid) == 0, "KVM_GET_SUPPORTED_CPUID");
	for (i = 0; i < cpuid.c.nent; i++)
		CHECK(!(cpuid.e[i].function == 7 && cpuid.e[i].index == 0 &&
			(cpuid.e[i].ecx & (1u << 16))), "5-level paging: LA57 offered");
	if (vm_create(&vm, kvm))
		return -1;
	CHECK(ioctl(vm.vcpu, KVM_GET_SREGS, &sregs) == 0, "KVM_GET_SREGS");
	sregs.cr4 |= (1 << 5) | (1 << 12);	/* PAE, LA57 */
	CHECK(ioctl(vm.vcpu, KVM_SET_SREGS, &sregs) < 0 && errno == EINVAL,
	      "5-level paging: KVM took CR4.LA57");
	vm_destroy(&vm);
	printf("KVMTEST: no 5-level paging ok\n");
	return 0;
}

struct mover {
	pthread_t target;
	volatile int stop;
};

/* Move the target between CPUs 0 and 1, every millisecond. */
static void *mover(void *arg)
{
	struct mover *m = arg;
	cpu_set_t set;
	int cpu = 0;

	while (!m->stop) {
		CPU_ZERO(&set);
		CPU_SET(cpu, &set);
		pthread_setaffinity_np(m->target, sizeof(set), &set);
		cpu ^= 1;
		usleep(1000);
	}
	return NULL;
}

/*
 * The guest's vector registers while its task migrates inside KVM_RUN: the
 * exits are all handled in the kernel, so nothing returns to userspace to
 * save them in between.
 */
static int fpu_migrate(int kvm)
{
	const unsigned long n = 100000;
	struct mover m = { .target = pthread_self() };
	pthread_t t;
	uint32_t val = 0;
	struct vm vm;

	if (vm_create(&vm, kvm) || enter_long_mode(&vm, fpu_start, fpu_end, n, 0))
		return -1;
	pthread_create(&t, NULL, mover, &m);
	for (;;) {
		CHECK(ioctl(vm.vcpu, KVM_RUN, 0) == 0, "KVM_RUN");
		if (vm.run->exit_reason == KVM_EXIT_IO && vm.run->io.port == 0x30) {
			val = *(uint32_t *)((char *)vm.run + vm.run->io.data_offset);
			continue;
		}
		break;
	}
	m.stop = 1;
	pthread_join(t, NULL);
	CHECK(vm.run->exit_reason == KVM_EXIT_HLT, "fpu migrate: exit %u", vm.run->exit_reason);
	CHECK(val == n, "fpu migrate: xmm8 counted %u of %lu", val, n);
	vm_destroy(&vm);
	printf("KVMTEST: fpu across migration ok\n");
	return 0;
}

/*
 * Guest state that KVM changes between runs must reach the CPU, which
 * keeps VMCB fields across VMRUNs on one core unless told they changed
 * (SVM's clean bits): IDTR and CR4, changed before each run, read by the
 * guest itself, on one core and then moving between two.
 */
static int state_between_runs(int kvm)
{
	struct kvm_sregs sregs;
	cpu_set_t set, old;
	struct vm vm;
	int round;

	if (vm_create(&vm, kvm) || enter_long_mode(&vm, state_start, state_end, 0, 0))
		return -1;
	pthread_getaffinity_np(pthread_self(), sizeof(old), &old);
	for (round = 0; round < 16; round++) {
		uint64_t base = 0x100000 + round * 0x1000, cr4;

		CPU_ZERO(&set);
		CPU_SET(round < 8 ? 0 : round & 1, &set);
		pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
		CHECK(ioctl(vm.vcpu, KVM_GET_SREGS, &sregs) == 0, "KVM_GET_SREGS");
		sregs.idt.base = base;
		sregs.idt.limit = 0xfff;
		sregs.cr4 = (1 << 5) | (1 << 9) | (round & 1 ? 1 << 10 : 0);
		cr4 = sregs.cr4;
		CHECK(ioctl(vm.vcpu, KVM_SET_SREGS, &sregs) == 0, "KVM_SET_SREGS");
		CHECK(ioctl(vm.vcpu, KVM_RUN, 0) == 0, "KVM_RUN");
		CHECK(vm.run->exit_reason == KVM_EXIT_IO && vm.run->io.port == 0x40,
		      "state between runs: exit %u", vm.run->exit_reason);
		CHECK(*(uint64_t *)(vm.mem + 0x3002) == base && *(uint16_t *)(vm.mem + 0x3000) == 0xfff,
		      "state between runs %d: guest IDTR %lx, set %lx", round,
		      *(uint64_t *)(vm.mem + 0x3002), base);
		CHECK(*(uint64_t *)(vm.mem + 0x3010) == cr4,
		      "state between runs %d: guest CR4 %lx, set %lx", round,
		      *(uint64_t *)(vm.mem + 0x3010), cr4);
	}
	pthread_setaffinity_np(pthread_self(), sizeof(old), &old);
	vm_destroy(&vm);
	printf("KVMTEST: state between runs ok\n");
	return 0;
}

/*
 * seL4 always intercepts RDPMC.  KVM emulates it: the counter's value where
 * there is a PMU, a #GP (here a shutdown, with no IDT) where there is none,
 * as on l4h, and never an exit the VMM cannot handle.
 */
static int rdpmc(int kvm)
{
	struct kvm_sregs sregs;
	struct vm vm;

	if (vm_create(&vm, kvm) || enter_long_mode(&vm, rdpmc_start, rdpmc_end, 0, 0))
		return -1;
	CHECK(ioctl(vm.vcpu, KVM_GET_SREGS, &sregs) == 0, "KVM_GET_SREGS");
	sregs.idt.base = 0;
	sregs.idt.limit = 0;
	CHECK(ioctl(vm.vcpu, KVM_SET_SREGS, &sregs) == 0, "KVM_SET_SREGS");
	CHECK(ioctl(vm.vcpu, KVM_RUN, 0) == 0, "KVM_RUN");
	CHECK(vm.run->exit_reason == KVM_EXIT_SHUTDOWN ||
	      (vm.run->exit_reason == KVM_EXIT_IO && vm.run->io.port == 0x40),
	      "rdpmc: exit %u", vm.run->exit_reason);
	printf("KVMTEST: rdpmc ok (%s)\n", vm.run->exit_reason == KVM_EXIT_IO ? "read" : "#GP");
	vm_destroy(&vm);
	return 0;
}

/* A 64-bit interrupt gate to `addr` in the code segment. */
static void gate64(uint8_t *idt, int vector, uint64_t addr)
{
	uint32_t *g = (uint32_t *)(idt + vector * 16);

	g[0] = (addr & 0xffff) | 8 << 16;
	g[1] = (addr & 0xffff0000) | 0x8e00;
	g[2] = addr >> 32;
	g[3] = 0;
}

/*
 * An NMI pending in an STI shadow: KVM single-steps the guest to the NMI
 * window with TF and RF set.  The #UD it then injects for a UD2 must not
 * carry that TF in its frame, where nothing could take it back, and the
 * NMI must still be delivered.
 */
static int nmi_singlestep_event(int kvm)
{
	struct kvm_vcpu_events ev;
	struct kvm_sregs sregs;
	struct kvm_regs regs;
	struct vm vm;
	uint32_t flags;

	if (vm_create(&vm, kvm) || enter_long_mode(&vm, nmiss_start, nmiss_end, 0, 0))
		return -1;
	gate64(vm.mem + 0x20000, 2, 0x1000 + (nmiss_nmi - nmiss_start));
	gate64(vm.mem + 0x20000, 6, 0x1000 + (nmiss_ud - nmiss_start));
	/* Delivery and IRETQ load CS and SS from the GDT: seg64's. */
	((uint64_t *)(vm.mem + 0x21000))[1] = 0x00af9b000000ffff;
	((uint64_t *)(vm.mem + 0x21000))[2] = 0x00cf93000000ffff;
	CHECK(ioctl(vm.vcpu, KVM_GET_SREGS, &sregs) == 0, "KVM_GET_SREGS");
	sregs.idt.base = 0x20000;
	sregs.idt.limit = 0xfff;
	sregs.gdt.base = 0x21000;
	sregs.gdt.limit = 23;
	CHECK(ioctl(vm.vcpu, KVM_SET_SREGS, &sregs) == 0, "KVM_SET_SREGS");
	CHECK(ioctl(vm.vcpu, KVM_GET_REGS, &regs) == 0, "KVM_GET_REGS");
	regs.rsp = 0x30000;
	/* An STI shadow comes with IF set: VMX refuses the entry otherwise. */
	regs.rflags |= 0x200;
	CHECK(ioctl(vm.vcpu, KVM_SET_REGS, &regs) == 0, "KVM_SET_REGS");
	CHECK(ioctl(vm.vcpu, KVM_GET_VCPU_EVENTS, &ev) == 0, "KVM_GET_VCPU_EVENTS");
	ev.nmi.pending = 1;
	ev.interrupt.shadow = KVM_X86_SHADOW_INT_STI;
	ev.flags = KVM_VCPUEVENT_VALID_NMI_PENDING | KVM_VCPUEVENT_VALID_SHADOW;
	CHECK(ioctl(vm.vcpu, KVM_SET_VCPU_EVENTS, &ev) == 0, "KVM_SET_VCPU_EVENTS");
	CHECK(ioctl(vm.vcpu, KVM_RUN, 0) == 0, "KVM_RUN");
	CHECK(vm.run->exit_reason == KVM_EXIT_IO && vm.run->io.port == 0x40,
	      "nmi single-step: exit %u", vm.run->exit_reason);
	flags = *(uint32_t *)((char *)vm.run + vm.run->io.data_offset);
	CHECK(!(flags & 0x100), "nmi single-step: the #UD frame has RFLAGS %x, with TF", flags);
	/* The NMI still comes, and its handler returns to the HLT. */
	CHECK(ioctl(vm.vcpu, KVM_RUN, 0) == 0, "KVM_RUN");
	CHECK(vm.run->exit_reason == KVM_EXIT_HLT, "nmi single-step: exit %u after the #UD",
	      vm.run->exit_reason);
	CHECK(ioctl(vm.vcpu, KVM_GET_VCPU_EVENTS, &ev) == 0, "KVM_GET_VCPU_EVENTS");
	CHECK(!ev.nmi.pending && !ev.nmi.injected, "nmi single-step: the NMI was not delivered");
	vm_destroy(&vm);
	printf("KVMTEST: nmi single-step and an injected exception ok\n");
	return 0;
}

/*
 * Without an in-kernel LAPIC, a guest lowering CR8 exits with
 * KVM_EXIT_SET_TPR, so the VMM can deliver what the TPR held back;
 * raising it does not exit.
 */
static int tpr_lowered(int kvm)
{
	struct vm vm;

	if (vm_create(&vm, kvm) || enter_long_mode(&vm, tpr_start, tpr_end, 0, 0))
		return -1;
	CHECK(ioctl(vm.vcpu, KVM_RUN, 0) == 0, "KVM_RUN");
	CHECK(vm.run->exit_reason == KVM_EXIT_SET_TPR && vm.run->cr8 == 0,
	      "tpr: exit %u with CR8 %llu, wanted SET_TPR with 0", vm.run->exit_reason,
	      (unsigned long long)vm.run->cr8);
	CHECK(ioctl(vm.vcpu, KVM_RUN, 0) == 0, "KVM_RUN");
	CHECK(vm.run->exit_reason == KVM_EXIT_HLT, "tpr: exit %u after SET_TPR", vm.run->exit_reason);
	vm_destroy(&vm);
	printf("KVMTEST: SET_TPR on a lowered CR8 ok\n");
	return 0;
}

/*
 * An IRQ window still open when the VCPU shuts down must not survive the
 * reset as an interrupt: run with a window requested and IF=0 into a
 * shutdown, then from the same VCPU with IF=1 and no window, which must
 * reach port 0x40 and not the vector 0 handler.
 */
static int irq_window_reset(int kvm)
{
	const uint32_t gp_error = 0x28;
	struct kvm_vcpu_events ev;
	struct kvm_sregs sregs;
	struct kvm_regs regs;
	struct vm vm;
	uint32_t received;

	if (vm_create(&vm, kvm) || enter_long_mode(&vm, vintr_start, vintr_end, 0, 0))
		return -1;
	CHECK(ioctl(vm.vcpu, KVM_GET_SREGS, &sregs) == 0, "KVM_GET_SREGS");
	sregs.idt.base = 0;
	sregs.idt.limit = 0;
	CHECK(ioctl(vm.vcpu, KVM_SET_SREGS, &sregs) == 0, "KVM_SET_SREGS");
	vm.run->request_interrupt_window = 1;
	CHECK(ioctl(vm.vcpu, KVM_RUN, 0) == 0, "KVM_RUN");
	CHECK(vm.run->exit_reason == KVM_EXIT_SHUTDOWN, "irq window reset: exit %u, wanted shutdown",
	      vm.run->exit_reason);
	vm.run->request_interrupt_window = 0;

	if (enter_long_mode(&vm, vintr_start, vintr_end, 0, 0))
		return -1;
	gate64(vm.mem + 0x20000, 0, 0x1000 + (vintr_v0 - vintr_start));
	gate64(vm.mem + 0x20000, 13, 0x1000 + (vintr_gp - vintr_start));
	((uint64_t *)(vm.mem + 0x21000))[1] = 0x00af9b000000ffff;
	((uint64_t *)(vm.mem + 0x21000))[2] = 0x00cf93000000ffff;
	CHECK(ioctl(vm.vcpu, KVM_GET_SREGS, &sregs) == 0, "KVM_GET_SREGS");
	sregs.idt.base = 0x20000;
	sregs.idt.limit = 0xfff;
	sregs.gdt.base = 0x21000;
	sregs.gdt.limit = 23;
	CHECK(ioctl(vm.vcpu, KVM_SET_SREGS, &sregs) == 0, "KVM_SET_SREGS");
	CHECK(ioctl(vm.vcpu, KVM_GET_REGS, &regs) == 0, "KVM_GET_REGS");
	regs.rip = 0x1000 + (vintr_ok - vintr_start);
	regs.rflags = 0x202;
	regs.rsp = 0x30000;
	CHECK(ioctl(vm.vcpu, KVM_SET_REGS, &regs) == 0, "KVM_SET_REGS");
	CHECK(ioctl(vm.vcpu, KVM_RUN, 0) == 0, "KVM_RUN");
	CHECK(vm.run->exit_reason == KVM_EXIT_IO, "irq window reset: exit %u", vm.run->exit_reason);
	CHECK(vm.run->io.port == 0x40, "irq window reset: an interrupt nobody queued reached the guest");
	printf("KVMTEST: IRQ window across a reset ok\n");

	/* The #GP handler reports the actual error word the guest received. */
	CHECK(ioctl(vm.vcpu, KVM_GET_VCPU_EVENTS, &ev) == 0, "#GP: KVM_GET_VCPU_EVENTS");
	ev.exception.injected = 1;
	ev.exception.nr = 13;
	ev.exception.has_error_code = 1;
	ev.exception.error_code = gp_error;
	ev.exception.pending = 0;
	ev.flags = 0;
	CHECK(ioctl(vm.vcpu, KVM_SET_VCPU_EVENTS, &ev) == 0, "#GP: KVM_SET_VCPU_EVENTS");
	CHECK(ioctl(vm.vcpu, KVM_RUN, 0) == 0 && vm.run->exit_reason == KVM_EXIT_IO &&
	      vm.run->io.port == 0x42 && vm.run->io.size == sizeof(received), "#GP: handler did not run");
	memcpy(&received, (char *)vm.run + vm.run->io.data_offset, sizeof(received));
	CHECK(received == gp_error, "#GP: injected %#x, handler received %#x", gp_error, received);
	vm_destroy(&vm);
	printf("KVMTEST: injected exception error code ok\n");
	return 0;
}

static void alarm_handler(int sig)
{
	(void)sig;
}

static int check_interrupted_regs(struct vm *vm, uint64_t marker)
{
	uint64_t spin_rip = 0x1000 + (notify_spin - notify_start);
	struct kvm_regs regs = { 0 };

	CHECK(ualarm(100000, 100000) != (useconds_t)-1, "notification: arm timer");
	for (int i = 0; i < 10; i++) {
		CHECK(ioctl(vm->vcpu, KVM_RUN, 0) == -1 && errno == EINTR,
		      "notification: KVM_RUN returned exit %u", vm->run->exit_reason);
		CHECK(ioctl(vm->vcpu, KVM_GET_REGS, &regs) == 0, "notification: KVM_GET_REGS");
		/* A signal may have arrived before the guest reached its loop. */
		if (regs.rip == spin_rip)
			break;
	}
	CHECK(regs.rip == spin_rip && regs.r15 == marker && (regs.rflags & 1),
	      "notification: RIP %#llx R15 %#llx RFLAGS %#llx", regs.rip, regs.r15, regs.rflags);
	return 0;
}

/* A timer interrupts KVM_RUN while the guest spins. The VMM must see
 * the registers at that instruction, including changes since the OUT. */
static int notification_regs(int kvm)
{
	const uint64_t marker = 0x123456789abcdef0ull;
	struct sigaction action = { .sa_handler = alarm_handler }, old;
	struct vm vm;
	int ret;

	if (vm_create(&vm, kvm) || enter_long_mode(&vm, notify_start, notify_end, marker, 0))
		return -1;
	CHECK(ioctl(vm.vcpu, KVM_RUN, 0) == 0 && vm.run->exit_reason == KVM_EXIT_IO &&
	      vm.run->io.port == 0x40, "notification: missing initial OUT");
	sigemptyset(&action.sa_mask);
	CHECK(sigaction(SIGALRM, &action, &old) == 0, "notification: sigaction");
	ret = check_interrupted_regs(&vm, marker);
	CHECK(ualarm(0, 0) != (useconds_t)-1, "notification: disarm timer");
	CHECK(sigaction(SIGALRM, &old, NULL) == 0, "notification: restore sigaction");
	vm_destroy(&vm);
	if (!ret)
		printf("KVMTEST: registers across a notification ok\n");
	return ret;
}

/*
 * Hyper-V enlightenments (#305): capabilities, supported Hyper-V CPUID,
 * host MSR access (VP_INDEX and REFERENCE_TSC), hypercall page patching
 * and invocation, and the Reference TSC page matching TIME_REF_COUNT.
 */
static int hyperv(int kvm)
{
	const uint32_t hv_vp_index = 0x40000002;
	const uint32_t hv_ref_tsc = 0x40000021;
	static const int want_caps[] = {
		KVM_CAP_HYPERV, KVM_CAP_HYPERV_VAPIC, KVM_CAP_HYPERV_SPIN,
		KVM_CAP_HYPERV_TIME, KVM_CAP_HYPERV_SYNIC, KVM_CAP_HYPERV_SYNIC2,
		KVM_CAP_HYPERV_VP_INDEX, KVM_CAP_HYPERV_CPUID, KVM_CAP_SYS_HYPERV_CPUID,
		KVM_CAP_HYPERV_TLBFLUSH, KVM_CAP_HYPERV_SEND_IPI,
		KVM_CAP_HYPERV_ENFORCE_CPUID, KVM_CAP_HYPERV_EVENTFD,
	};
	struct {
		struct kvm_cpuid2 c;
		struct kvm_cpuid_entry2 e[32];
	} hv_cpuid = { .c.nent = 32 };
	struct {
		struct kvm_cpuid2 c;
		struct kvm_cpuid_entry2 e[128];
	} base_cpuid = { .c.nent = 128 }, merged_cpuid = { .c.nent = 0 };
	struct {
		struct kvm_msrs m;
		struct kvm_msr_entry e[2];
	} msrs = {
		.m.nmsrs = 2,
		.e = {
			{ .index = hv_vp_index, .data = 5 },
			{ .index = hv_ref_tsc, .data = 0 },
		},
	};
	struct hv_tsc_page {
		uint32_t tsc_sequence;
		uint32_t reserved1;
		uint64_t tsc_scale;
		int64_t tsc_offset;
	} *tsc_page;
	struct kvm_regs regs;
	struct vm vm;
	uint64_t *res, t0, t1, guest_tsc, ref_from_page;
	uint32_t hv_iface = 0, hv_feat = 0;
	uint8_t want_hc_op = host_vendor() == 0x68747541 ? 0xd9 : 0xc1;
	size_t i;

	for (i = 0; i < sizeof(want_caps) / sizeof(want_caps[0]); i++)
		CHECK(ioctl(kvm, KVM_CHECK_EXTENSION, want_caps[i]) > 0,
		      "hyperv: missing KVM cap %d", want_caps[i]);
	CHECK(ioctl(kvm, KVM_CHECK_EXTENSION, KVM_CAP_HYPERV_ENLIGHTENED_VMCS) == 0,
	      "hyperv: unexpected ENLIGHTENED_VMCS");
	CHECK(ioctl(kvm, KVM_CHECK_EXTENSION, KVM_CAP_HYPERV_DIRECT_TLBFLUSH) == 0,
	      "hyperv: unexpected DIRECT_TLBFLUSH");

	CHECK(ioctl(kvm, KVM_GET_SUPPORTED_HV_CPUID, &hv_cpuid) == 0,
	      "hyperv: sys KVM_GET_SUPPORTED_HV_CPUID");
	for (i = 0; i < hv_cpuid.c.nent; i++) {
		if (hv_cpuid.e[i].function == 0x40000001)
			hv_iface = hv_cpuid.e[i].eax;
		else if (hv_cpuid.e[i].function == 0x40000003)
			hv_feat = hv_cpuid.e[i].eax;
	}
	CHECK(hv_iface == 0x31237648, "hyperv: interface %#x, wanted Hv#1", hv_iface);
	/* TIME_REF_COUNT (1), HYPERCALL (5), VP_INDEX (6), REFERENCE_TSC (9). */
	CHECK((hv_feat & ((1u << 1) | (1u << 5) | (1u << 6) | (1u << 9))) ==
	      ((1u << 1) | (1u << 5) | (1u << 6) | (1u << 9)),
	      "hyperv: features %#x missing required bits", hv_feat);

	if (vm_create(&vm, kvm))
		return -1;
	hv_cpuid.c.nent = 32;
	CHECK(ioctl(vm.vcpu, KVM_GET_SUPPORTED_HV_CPUID, &hv_cpuid) == 0,
	      "hyperv: vcpu KVM_GET_SUPPORTED_HV_CPUID");
	/* Expose Hyper-V leaves in place of KVM's 0x40000000..0x400000ff leaves
	 * so kvm_hv_set_cpuid() sets vcpu->arch.hyperv_enabled. */
	CHECK(ioctl(kvm, KVM_GET_SUPPORTED_CPUID, &base_cpuid) == 0,
	      "hyperv: KVM_GET_SUPPORTED_CPUID");
	for (i = 0; i < base_cpuid.c.nent; i++) {
		if (base_cpuid.e[i].function >= 0x40000000u &&
		    base_cpuid.e[i].function <= 0x400000ffu)
			continue;
		CHECK(merged_cpuid.c.nent < 128, "hyperv: cpuid table overflow");
		merged_cpuid.e[merged_cpuid.c.nent++] = base_cpuid.e[i];
	}
	for (i = 0; i < hv_cpuid.c.nent; i++) {
		CHECK(merged_cpuid.c.nent < 128, "hyperv: cpuid table overflow");
		merged_cpuid.e[merged_cpuid.c.nent++] = hv_cpuid.e[i];
	}
	CHECK(ioctl(vm.vcpu, KVM_SET_CPUID2, &merged_cpuid) == 0,
	      "hyperv: KVM_SET_CPUID2");

	if (enter_long_mode(&vm, hv_start, hv_end, 0, 0))
		return -1;

	CHECK(ioctl(vm.vcpu, KVM_SET_MSRS, &msrs) == 2, "hyperv: KVM_SET_MSRS");
	msrs.e[0].data = 0;
	msrs.e[1].data = ~0ull;
	CHECK(ioctl(vm.vcpu, KVM_GET_MSRS, &msrs) == 2, "hyperv: KVM_GET_MSRS");
	CHECK(msrs.e[0].data == 5 && msrs.e[1].data == 0,
	      "hyperv: host MSRs vp_index=%llu ref_tsc=%#llx",
	      (unsigned long long)msrs.e[0].data, (unsigned long long)msrs.e[1].data);

	CHECK(ioctl(vm.vcpu, KVM_GET_REGS, &regs) == 0, "hyperv: KVM_GET_REGS");
	regs.rsp = 0x30000;
	CHECK(ioctl(vm.vcpu, KVM_SET_REGS, &regs) == 0, "hyperv: KVM_SET_REGS");
	CHECK(ioctl(vm.vcpu, KVM_RUN, 0) == 0, "hyperv: KVM_RUN");
	CHECK(vm.run->exit_reason == KVM_EXIT_HLT, "hyperv: exit %u, wanted HLT",
	      vm.run->exit_reason);

	res = (uint64_t *)(vm.mem + 0x50000);
	CHECK(res[0] == 5, "hyperv: guest VP_INDEX %lu, wanted 5", res[0]);
	CHECK(res[1] == 0, "hyperv: spin-wait hypercall status %#lx", res[1]);
	/* HVCALL_FLUSH_VIRTUAL_ADDRESS_LIST returns status 0 and reps_completed=1 in [43:32]. */
	CHECK(res[2] == (1ull << 32), "hyperv: flush-va-list hypercall result %#lx", res[2]);
	/* Patched hypercall page: vmcall (0f 01 c1) on Intel, vmmcall (0f 01 d9) on AMD, then ret. */
	CHECK(vm.mem[0x51000] == 0x0f && vm.mem[0x51001] == 0x01 &&
	      vm.mem[0x51002] == want_hc_op && vm.mem[0x51003] == 0xc3,
	      "hyperv: unexpected hypercall page bytes %02x %02x %02x %02x (wanted op %02x)",
	      vm.mem[0x51000], vm.mem[0x51001], vm.mem[0x51002], vm.mem[0x51003], want_hc_op);
	t0 = res[3];
	t1 = res[4];
	guest_tsc = res[5];
	CHECK(t1 > t0, "hyperv: TIME_REF_COUNT did not advance (%lu -> %lu)", t0, t1);

	tsc_page = (struct hv_tsc_page *)(vm.mem + 0x52000);
	CHECK(tsc_page->tsc_sequence != 0 && tsc_page->tsc_sequence != 0xffffffffu,
	      "hyperv: invalid Reference TSC sequence %#x", tsc_page->tsc_sequence);
	CHECK(tsc_page->tsc_scale != 0, "hyperv: zero Reference TSC scale");
	ref_from_page = (uint64_t)(((__uint128_t)guest_tsc * tsc_page->tsc_scale) >> 64) +
			tsc_page->tsc_offset;
	CHECK(ref_from_page >= t1 && ref_from_page - t1 < 10000000ull,
	      "hyperv: Reference TSC %lu disagrees with TIME_REF_COUNT %lu",
	      ref_from_page, t1);

	vm_destroy(&vm);
	printf("KVMTEST: hyperv ok\n");
	return 0;
}

struct job {
	int kvm, ret;
};

static void *parallel_vm(void *arg)
{
	struct job *j = arg;

	j->ret = long_mode(j->kvm, 16ul << 20, 50000000, "parallel VM");
	return NULL;
}

int main(void)
{
	int kvm = open("/dev/kvm", O_RDWR | O_CLOEXEC), i;
	pthread_t t[2];
	struct job jobs[2];

	printf("KVMTEST: start\n");
	if (kvm < 0) {
		printf("KVMTEST: FAIL (no /dev/kvm: %s)\n", strerror(errno));
		return 1;
	}
	printf("KVMTEST: API version %d\n", ioctl(kvm, KVM_GET_API_VERSION, 0));
	real_mode(kvm);
	long_mode(kvm, 0, 0, "long mode");
	long_mode(kvm, MEM_SIZE - (4ul << 20), 0, "62 MiB of EPT faults");
	long_mode(kvm, 1 << 20, 2000000000, "long run");
	slot_replace(kvm);
	dirty_log(kvm);
	fpu_migrate(kvm);
	xcr0(kvm);
	smap_paging(kvm);
	five_level(kvm);
	state_between_runs(kvm);
	rdpmc(kvm);
	nmi_singlestep_event(kvm);
	tpr_lowered(kvm);
	irq_window_reset(kvm);
	notification_regs(kvm);
	hyperv(kvm);
	for (i = 0; i < 2; i++) {
		jobs[i].kvm = kvm;
		pthread_create(&t[i], NULL, parallel_vm, &jobs[i]);
	}
	for (i = 0; i < 2; i++)
		pthread_join(t[i], NULL);
	for (i = 0; i < 20 && !failures; i++)
		if (long_mode(kvm, 1 << 20, 0, "VM reuse"))
			break;
	printf(failures ? "KVMTEST: FAIL\n" : "KVMTEST: PASS\n");
	return failures != 0;
}
