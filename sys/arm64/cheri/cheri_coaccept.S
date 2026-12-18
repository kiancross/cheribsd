/*-
 * Copyright (c) 2020, 2021 Edward Tomasz Napierala <trasz@FreeBSD.org>
 * All rights reserved.
 *
 * This software was developed by SRI International and the University of
 * Cambridge Computer Laboratory under DARPA/AFRL contract (FA8750-10-C-0237)
 * ("CTSRD"), as part of the DARPA CRASH research programme.
 *
 * This software was developed by the University of Cambridge Computer
 * Laboratory as part of the CHERI for Hypervisors and Operating Systems
 * (CHaOS) project, funded by EPSRC grant EP/V000292/1.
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

#include <sys/elf_common.h>
#include <sys/errno.h>
#include <sys/syscall.h>

#include <machine/asm.h>
#include <machine/cherireg.h>
#include <machine/switcher.h>

/*
 * As in the cocall switcher, the "caller" is the code that called
 * cocall(2).  We -- the code calling into coaccept(2) -- are the callee.
 *
 * While the PC is in a switcher, the kernel holds back caught signals, because
 * a handler's signal frame would hold the switcher's registers (see
 * colocation_handler_must_wait()).  The exception is the call to covacate(2)
 * below.
 *
 * The switchercb is pointed to by c29 (callee side) and, later on,
 * c8 (caller side).
 */

SWITCHER_ENTRY(switcher_coaccept)
	/* SWITCHER_COPY copies only multiples of 16 bytes. */
	BRANCH_IF_NOT_MULTIPLE_OF_16 x4, .Linvalid_argument
	BRANCH_IF_NOT_MULTIPLE_OF_16 x6, .Linvalid_argument

	/* SWITCHER_COPY copies capabilities, which must be 16-byte aligned. */
	BRANCH_IF_NOT_MULTIPLE_OF_16 x3, .Linvalid_argument
	BRANCH_IF_NOT_MULTIPLE_OF_16 x5, .Linvalid_argument

	/*
	 * A cocall stores a capability through the cookie pointer, which
	 * must be 16-byte aligned.
	 */
	BRANCH_IF_NOT_MULTIPLE_OF_16 x2, .Linvalid_argument

	/*
	 * Load the capability to the caller's control block, which is also the
	 * callee's lock.  The lock is NULL only while the callee waits for a
	 * call, so a coaccept() that finds it NULL comes from code that runs
	 * during that wait, such as a signal handler that interrupted it.  Fail
	 * before the saves below, because the next cocall restores the waiting
	 * coaccept()'s context, and the saves would overwrite it.
	 */
SWITCHER_LABEL(switcher_coaccept_lock_start)
	ldr	c8, SCB_CALLER_SCB(c29)
SWITCHER_LABEL(switcher_coaccept_lock_end)
	gctag	x9, c8
	cbz	x9, .Lalready_waiting

	/*
	 * Save the callee's CPU context in the callee's control block.
	 */
	SWITCHER_SAVE c29

	/*
	 * Save the pointer to the cookie.
	 */
	str	c2, SCB_COOKIEP(c29)

	/*
	 * Save the data transfer args.
	 */
	str	c5, SCB_INBUF(c29)
	str	x6, SCB_INLEN(c29)

	/*
	 * Is this the first invocation of coaccept, or rather a response
	 * for a cocall?  If the former, call covacate(2).
	 */
	gclen	x9, c8
	cbnz	x9, .Lhave_caller
	stlr	czr, SCB_CALLER_SCB(c29)

	/*
	 * A signal can arrive with the PC on the syscall instruction, before
	 * covacate(2) has blanked the registers, and the kernel then copies
	 * them into the handler's signal frame, so zero c29 first.
	 * Through the capability to the SCB, the handler could read
	 * scb_target_unsealcap, which can unseal any target and seal any
	 * capability as a target.
	 */
	mov	x29, 0
	mov	x8, SYS_covacate
SWITCHER_LABEL(switcher_coaccept_covacate)
	svc	#0

	/* Not reached: covacate(2) does not return. */
	udf	#0
SWITCHER_LABEL(switcher_coaccept_covacate_end)

.Lhave_caller:
	/*
	 * If our last coaccept() failed as the caller's cocall reached us, we
	 * never received that cocall, and the output buffer holds no reply to
	 * it, so fail that cocall instead of replying.
	 */
	ldr	w9, SCB_TARGET_FAILED(c8)
	cbnz	w9, .Ltarget_failed

	/*
	 * Copy the callee's output buffer into the caller's input buffer.  Do
	 * this before restoring the caller's context, so that if the load from
	 * the callee's output buffer faults, switcher_coaccept_callee_onfault
	 * returns to the callee with its registers still loaded.
	 */
	SWITCHER_COPY c8, c3, x4, x14, \
	    start_label=switcher_coaccept_copy_start, \
	    store_label=switcher_coaccept_copy_store, \
	    end_label=switcher_coaccept_copy_end

	/*
	 * Restore the caller's context.
	 */
	SWITCHER_RESTORE c8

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
	ldr	c12, SCB_RUNNER_SCB(c29)
	str	c8, SCB_GUEST_SCB(c12)
	str	c12, SCB_RUNNER_SCB(c8)

	/*
	 * Zero out the caller's scb_target_scb and our scb_caller_scb,
	 * releasing the spinlock.  With the store-release, a caller that
	 * takes the lock next also sees the callee's context saved above.
	 */
	str	czr, SCB_TARGET_SCB(c8)
	stlr	czr, SCB_CALLER_SCB(c29)

	SWITCHER_CLEAR_ERROR_FLAG
	mov	x0, x14

.Lreturn:
	SWITCHER_RETURN

.Linvalid_argument:
.Lalready_waiting:
	mov	x0, #EINVAL
	SWITCHER_SET_ERROR_FLAG
	b	.Lreturn

SWITCHER_LABEL(switcher_coaccept_lock_onfault)
	/*
	 * The kernel resumes here when loading the lock faults because the
	 * callee's SCB is not mapped, such as when this process inherited the
	 * capability to it across fork().  The load is the switcher's first
	 * access to the SCB, so the callee's registers are still its own.
	 */
	mov	x0, #ENOLINK
	SWITCHER_SET_ERROR_FLAG
	b	.Lreturn

.Ltarget_failed:
	mov	x0, #ECONNRESET

SWITCHER_LABEL(switcher_coaccept_caller_onfault)
	/*
	 * Fail the caller's cocall with the errno in x0: switch to the caller
	 * as a reply does, and leave the callee waiting for its next call.
	 * The kernel also resumes here, with the copy's errno in x0, when the
	 * store into the caller's input buffer faults.
	 */
	SWITCHER_RESTORE c8
	ldr	c12, SCB_RUNNER_SCB(c29)
	str	c8, SCB_GUEST_SCB(c12)
	str	c12, SCB_RUNNER_SCB(c8)
	str	czr, SCB_TARGET_SCB(c8)
	stlr	czr, SCB_CALLER_SCB(c29)

	SWITCHER_SET_ERROR_FLAG
	b	.Lreturn

SWITCHER_LABEL(switcher_coaccept_callee_onfault)
	/*
	 * The kernel resumes here, with an errno in x0, when the copy's load
	 * from the callee's output buffer faults.  The registers still hold the
	 * callee's context, so return the errno from its coaccept().  The
	 * caller keeps the callee's lock and waits for the callee's next
	 * coaccept() to reply.
	 */
	SWITCHER_SET_ERROR_FLAG
	b	.Lreturn
END(switcher_coaccept)

eswitcher_coaccept:
	.data
	.align	3
	.globl szswitcher_coaccept
	.type szswitcher_coaccept,@object

szswitcher_coaccept:
	.long eswitcher_coaccept - switcher_coaccept
	.size szswitcher_coaccept, . - szswitcher_coaccept

GNU_PROPERTY_AARCH64_FEATURE_1_NOTE(GNU_PROPERTY_AARCH64_FEATURE_1_VAL)