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
#include <machine/asm.h>
#include <machine/cherireg.h>
#include <machine/switcher.h>

.option capmode

/*
 * Register usage: we save and restore csp and cra.  The rest gets zeroed;
 * the libc wrappers are responsible for saving and restoring the context.
 *
 * Layout of 'struct switchercb', pointed to by ct6/idc (caller) and,
 * later on, ct0 (callee), is described in sys/riscv/include/proc.h.
 */
#define	caller	ct6
#define	callee	ct0

SWITCHER_ENTRY(switcher_cocall)
	/* SWITCHER_COPY copies only multiples of 16 bytes. */
	BRANCH_IF_NOT_MULTIPLE_OF_16 a4, .Linvalid_argument
	BRANCH_IF_NOT_MULTIPLE_OF_16 a6, .Linvalid_argument

	/* SWITCHER_COPY copies capabilities, which must be 16-byte aligned. */
	BRANCH_IF_NOT_MULTIPLE_OF_16 a3, .Linvalid_argument
	BRANCH_IF_NOT_MULTIPLE_OF_16 a5, .Linvalid_argument

	/*
	 * Save the caller's stack pointer and return address (PCC)
	 * in the caller's control block.
	 *
	 * XXX: Make sure the IDC is cleared if we get a signal while here.
	 */
	SWITCHER_SAVE caller, start_label=switcher_cocall_save_start, \
	    end_label=switcher_cocall_save_end

	/*
	 * Save the data transfer args.
	 */
	csc	ca5, SCB_INBUF(caller)
	csd	a6, SCB_INLEN(caller)

	/*
	 * Unseal the callee's control block.
	 */
	clc	callee, SCB_TARGET_UNSEALCAP(caller)
	cunseal	callee, ca2, callee		/* Unseal the callee control block */

	/*
	 * Return EINVAL if the target is not a capability sealed with the type
	 * of a callee control block.  Unsealing such a target does not trap,
	 * but gives an untagged capability.
	 */
	cgettag	t1, callee
	beqz	t1, .Linvalid_target

	/*
	 * Save the capability to the callee's control block in the caller
	 * context.  Clear the target-failed mark, so that a mark left by an
	 * earlier cocall cannot fail this one.
	 */
	csc	callee, SCB_TARGET_SCB(caller)
	csw	zero, SCB_TARGET_FAILED(caller)
.Ltake_lock:
	/*
	 * Save the capability to the caller's control block in the callee
	 * context.  This also serves as the callee's spinlock.  The
	 * load-reserved and store-conditional pair stops two callers on
	 * different CPUs from both taking it.  The acquire pairs with
	 * coaccept's release of the spinlock (a fence, then a plain store),
	 * so we read the callee's context only after the callee has saved
	 * it.  The release also means that the callee's reply, which takes
	 * our SCB's address from the lock, sees the registers saved above,
	 * even if the reply runs on another CPU.
	 */
SWITCHER_LABEL(switcher_cocall_lock_start)
	clr.c.aq	ct1, SCB_CALLER_SCB(callee)
	cgettag	t2, ct1
	bnez	t2, .Llock_busy
	csc.c.rl	t3, caller, SCB_CALLER_SCB(callee)
SWITCHER_LABEL(switcher_cocall_lock_end)
	bnez	t3, .Ltake_lock

	/*
	 * Put the caller cookie (caller's data capability with the tag
	 * stripped off) where the callee wants it.
	 */
	clc	ct5, SCB_COOKIEP(callee)
	beqz	t5, .Lcookie_done
	ccleartag	ca1, ca1
SWITCHER_LABEL(switcher_cocall_cookie_start)
	csc	ca1, 0(ct5)
SWITCHER_LABEL(switcher_cocall_cookie_end)
.Lcookie_done:

	/*
	 * Copy the caller's output buffer into the callee's input buffer.
	 */
	SWITCHER_COPY callee, ca3, a4, a0, \
	    start_label=switcher_cocall_copy_start, \
	    store_label=switcher_cocall_copy_store, \
	    end_label=switcher_cocall_copy_end

	/*
	 * Restore the callee's context.
	 */
	SWITCHER_RESTORE callee

	/*
	 * The callee's code is now running on this thread, so update the guest
	 * field of the thread's SCB, and copy the caller's runner field to the
	 * callee's.  The switcher holds the caller's SCB, which is not
	 * necessarily the thread's (the caller's code may be running as a guest
	 * on another process's thread), so it uses the runner field, which
	 * points to the thread's SCB.
	 */
	clc	ct1, SCB_RUNNER_SCB(caller)
	csc	callee, SCB_GUEST_SCB(ct1)
	csc	ct1, SCB_RUNNER_SCB(callee)

	SWITCHER_CLEAR_ERROR_FLAG

.Lreturn:
	SWITCHER_RETURN

.Linvalid_argument:
.Linvalid_target:
	li	a0, EINVAL
	SWITCHER_SET_ERROR_FLAG
	j	.Lreturn

.Llock_busy:
	/*
	 * The spinlock is already taken.  Or is it?
	 */
	cgetlen	t2, ct1

	/*
	 * It is, go around.
	 */
	bnez	t2, .Ltake_lock

	/*
	 * No: length zero means we need to return error encoded as offset.
	 */
	cgetoffset	a0, ct1
	SWITCHER_SET_ERROR_FLAG
	j	.Lreturn

SWITCHER_LABEL(switcher_cocall_save_onfault)
	/*
	 * The kernel resumes here when the save's first store faults because
	 * the caller's SCB is not mapped, such as when this process inherited
	 * the capability to it across fork().  The window covers only that
	 * store, the switcher's first access to the SCB: the SCB is one page,
	 * so once the store succeeds, no later access can fault for this
	 * reason.  The switcher has written nothing, and the caller's
	 * registers are still its own.
	 */
	li	a0, ENOLINK
	SWITCHER_SET_ERROR_FLAG
	j	.Lreturn

SWITCHER_LABEL(switcher_cocall_lock_onfault)
	/*
	 * The kernel resumes here when taking the lock faults because the
	 * callee's SCB is not mapped, such as when this process inherited the
	 * target across fork().  The caller's registers are still its own, so
	 * the only undo is to clear scb_target_scb, which would otherwise keep
	 * pointing to an unmapped SCB.
	 */
	csc	cnull, SCB_TARGET_SCB(caller)
	li	a0, ENOLINK
	SWITCHER_SET_ERROR_FLAG
	j	.Lreturn

SWITCHER_LABEL(switcher_cocall_callee_onfault)
	/*
	 * The kernel resumes here, with an errno in a0, when the store through
	 * the callee's cookie pointer, or into its input buffer, faults.  Both
	 * are the callee's, so switch to the callee as a successful cocall
	 * does, but return the errno from its coaccept().  This cocall keeps
	 * the callee's lock and waits.  The callee never received this cocall,
	 * so mark it, and the callee's next coaccept() fails it instead of
	 * replying.
	 */
	li	t1, 1
	csw	t1, SCB_TARGET_FAILED(caller)

	SWITCHER_RESTORE callee
	clc	ct1, SCB_RUNNER_SCB(caller)
	csc	callee, SCB_GUEST_SCB(ct1)
	csc	ct1, SCB_RUNNER_SCB(callee)

	SWITCHER_SET_ERROR_FLAG
	j	.Lreturn

SWITCHER_LABEL(switcher_cocall_copy_onfault)
	/*
	 * The kernel resumes here, with an errno in a0, when the copy loop's
	 * load from the caller's output buffer faults.
	 */

	/*
	 * Release the callee's lock, but leave this cocall's cookie and partial
	 * copy.  They are the callee's memory, and mean nothing to it until a
	 * cocall succeeds and writes them again.
	 */
	clc	ct1, SCB_TARGET_SCB(caller)
	fence	rw, w
	csc	cnull, SCB_CALLER_SCB(ct1)

	/* Clear state in the caller's scb. */
	csc	cnull, SCB_TARGET_SCB(caller)

	SWITCHER_SET_ERROR_FLAG
	j	.Lreturn

END(switcher_cocall)

eswitcher_cocall:
	.data
	.align	3
	.globl szswitcher_cocall
	.type szswitcher_cocall,@object
szswitcher_cocall:
	.long eswitcher_cocall - switcher_cocall
	.size szswitcher_cocall, . - szswitcher_cocall
