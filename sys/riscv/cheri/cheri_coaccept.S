/*-
 * Copyright (c) 2020 Edward Tomasz Napierala <trasz@FreeBSD.org>
 * All rights reserved.
 *
 * This software was developed by SRI International and the University of
 * Cambridge Computer Laboratory under DARPA/AFRL contract (FA8750-10-C-0237)
 * ("CTSRD"), as part of the DARPA CRASH research programme.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#include "assym.inc"

#include <sys/errno.h>
#include <sys/syscall.h>
#include <machine/asm.h>
#include <machine/cherireg.h>
#include <machine/switcher.h>

.option capmode

/*
 * As in the cocall switcher, the "caller" is the code that called
 * cocall(2).  We -- the code calling into coaccept(2) -- are the callee.
 *
 * Register usage: we save and restore csp, cra, and fcsr.  The rest gets
 * zeroed; the libc wrappers are responsible for saving and restoring the
 * context.
 *
 * While the PC is in a switcher, the kernel holds back caught signals, because
 * a handler's signal frame would hold the switcher's registers (see
 * colocation_handler_must_wait()).  The exception is the call to covacate(2)
 * below.
 *
 * Layout of 'struct switchercb', pointed to by ct6/idc (callee side) and,
 * later on, ct0 (caller side), is described in sys/riscv/include/proc.h.
 */
#define	caller	ct0
#define	callee	ct6

SWITCHER_ENTRY(switcher_coaccept)
	/* SWITCHER_COPY copies only multiples of 16 bytes. */
	BRANCH_IF_NOT_MULTIPLE_OF_16 a4, .Linvalid_argument
	BRANCH_IF_NOT_MULTIPLE_OF_16 a6, .Linvalid_argument

	/* SWITCHER_COPY copies capabilities, which must be 16-byte aligned. */
	BRANCH_IF_NOT_MULTIPLE_OF_16 a3, .Linvalid_argument
	BRANCH_IF_NOT_MULTIPLE_OF_16 a5, .Linvalid_argument

	/*
	 * A cocall stores a capability through the cookie pointer, which
	 * must be 16-byte aligned.
	 */
	BRANCH_IF_NOT_MULTIPLE_OF_16 a2, .Linvalid_argument

	/*
	 * Load the capability to the caller's control block, which is also the
	 * callee's lock.  The lock is NULL only while the callee waits for a
	 * call, so a coaccept() that finds it NULL comes from code that runs
	 * during that wait, such as a signal handler that interrupted it.  Fail
	 * before the saves below, because the next cocall restores the waiting
	 * coaccept()'s context, and the saves would overwrite it.
	 */
SWITCHER_LABEL(switcher_coaccept_lock_start)
	clc	caller, SCB_CALLER_SCB(callee)
SWITCHER_LABEL(switcher_coaccept_lock_end)
	cgettag	t1, caller
	beqz	t1, .Lalready_waiting

	/*
	 * Save the callee's CPU context in the callee's control block.
	 */
	SWITCHER_SAVE callee

	/*
	 * Save the pointer to the cookie.
	 */
	csc	ca2, SCB_COOKIEP(callee)

	/*
	 * Save the data transfer args.
	 */
	csc	ca5, SCB_INBUF(callee)
	csd	a6, SCB_INLEN(callee)

	/*
	 * Is this the first invocation of coaccept, or rather a response
	 * for a cocall?  If the former, call covacate(2).
	 */
	cgetlen	t1, caller
	bnez	t1, .Lhave_caller
	fence	rw, w
	csc	cnull, SCB_CALLER_SCB(callee)

	/*
	 * A signal can arrive with the PC on the syscall instruction, before
	 * covacate(2) has blanked the registers, and the kernel then copies
	 * them into the handler's signal frame, so zero ct6 first.
	 * Through the capability to the SCB, the handler could read
	 * scb_target_unsealcap, which can unseal any target and seal any
	 * capability as a target.
	 */
	cmove	callee, cnull
	li	t0, SYS_covacate
SWITCHER_LABEL(switcher_coaccept_covacate)
	ecall

	/* Not reached: covacate(2) does not return. */
	unimp
SWITCHER_LABEL(switcher_coaccept_covacate_end)

.Lhave_caller:
	/*
	 * If our last coaccept() failed as the caller's cocall reached us, we
	 * never received that cocall, and the output buffer holds no reply to
	 * it, so fail that cocall instead of replying.
	 */
	clw	t1, SCB_TARGET_FAILED(caller)
	bnez	t1, .Ltarget_failed

	/*
	 * Copy the callee's output buffer into the caller's input buffer.  Do
	 * this before restoring the caller's context, so that if the load from
	 * the callee's output buffer faults, switcher_coaccept_callee_onfault
	 * returns to the callee with its registers still loaded.
	 */
	SWITCHER_COPY caller, ca3, a4, a0, \
	    start_label=switcher_coaccept_copy_start, \
	    store_label=switcher_coaccept_copy_store, \
	    end_label=switcher_coaccept_copy_end

	/*
	 * Restore the caller's context.
	 */
	SWITCHER_RESTORE caller

	/*
	 * The caller's code is now running on this thread, so update the guest
	 * field of the thread's SCB, and copy the callee's runner field to the
	 * caller's.  The switcher holds the callee's SCB, which is not
	 * necessarily the thread's (the callee's code may be running as a guest
	 * on another process's thread), so it uses the runner field, which
	 * points to the thread's SCB.
	 *
	 * Do this before we release the callee's lock below, so that another
	 * caller's cocall cannot overwrite the callee's runner field while we
	 * still need it to find which thread we are on.
	 */
	clc	ct1, SCB_RUNNER_SCB(callee)
	csc	caller, SCB_GUEST_SCB(ct1)
	csc	ct1, SCB_RUNNER_SCB(caller)

	/*
	 * Zero out the caller's scb_target_scb and our scb_caller_scb,
	 * releasing the spinlock.  With the fence before the store, a caller
	 * that takes the lock next also sees the callee's context saved
	 * above.
	 */
	csc	cnull, SCB_TARGET_SCB(caller)
	fence	rw, w
	csc	cnull, SCB_CALLER_SCB(callee)

	SWITCHER_CLEAR_ERROR_FLAG

.Lreturn:
	SWITCHER_RETURN

.Linvalid_argument:
.Lalready_waiting:
	li	a0, EINVAL
	SWITCHER_SET_ERROR_FLAG
	j	.Lreturn

SWITCHER_LABEL(switcher_coaccept_lock_onfault)
	/*
	 * The kernel resumes here when loading the lock faults because the
	 * callee's SCB is not mapped, such as when this process inherited the
	 * capability to it across fork().  The load is the switcher's first
	 * access to the SCB, so the callee's registers are still its own.
	 */
	li	a0, ENOLINK
	SWITCHER_SET_ERROR_FLAG
	j	.Lreturn

.Ltarget_failed:
	li	a0, ECONNRESET

SWITCHER_LABEL(switcher_coaccept_caller_onfault)
	/*
	 * Fail the caller's cocall with the errno in a0: switch to the caller
	 * as a reply does, and leave the callee waiting for its next call.
	 * The kernel also resumes here, with the copy's errno in a0, when the
	 * store into the caller's input buffer faults.
	 */
	SWITCHER_RESTORE caller
	clc	ct1, SCB_RUNNER_SCB(callee)
	csc	caller, SCB_GUEST_SCB(ct1)
	csc	ct1, SCB_RUNNER_SCB(caller)
	csc	cnull, SCB_TARGET_SCB(caller)
	fence	rw, w
	csc	cnull, SCB_CALLER_SCB(callee)

	SWITCHER_SET_ERROR_FLAG
	j	.Lreturn

SWITCHER_LABEL(switcher_coaccept_callee_onfault)
	/*
	 * The kernel resumes here, with an errno in a0, when the copy's load
	 * from the callee's output buffer faults.  The registers still hold the
	 * callee's context, so return the errno from its coaccept().  The
	 * caller keeps the callee's lock and waits for the callee's next
	 * coaccept() to reply.
	 */
	SWITCHER_SET_ERROR_FLAG
	j	.Lreturn
END(switcher_coaccept)

eswitcher_coaccept:

	.data
	.align	3
	.globl szswitcher_coaccept
	.type szswitcher_coaccept,@object
szswitcher_coaccept:
	.long eswitcher_coaccept - switcher_coaccept
	.size szswitcher_coaccept, . - szswitcher_coaccept
