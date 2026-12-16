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

#include <machine/asm.h>
#include <machine/cherireg.h>
#include <machine/switcher.h>

/*
 * Register usage: SWITCHER_SAVE saves the caller's context in the caller's
 * control block, SWITCHER_RESTORE loads the callee's context, and
 * SWITCHER_RETURN zeroes every other general-purpose and FP register but
 * x0, which holds the return value.  So _cocall() in libsys saves only the
 * registers that blrs overwrites, c29 and c30.
 *
 * The switchercb is pointed to by c29 (caller) and, later on, c8 (callee).
 */

SWITCHER_ENTRY(switcher_cocall)
	/* SWITCHER_COPY copies only multiples of 16 bytes. */
	BRANCH_IF_NOT_MULTIPLE_OF_16 x4, .Linvalid_argument
	BRANCH_IF_NOT_MULTIPLE_OF_16 x6, .Linvalid_argument

	/* SWITCHER_COPY copies capabilities, which must be 16-byte aligned. */
	BRANCH_IF_NOT_MULTIPLE_OF_16 x3, .Linvalid_argument
	BRANCH_IF_NOT_MULTIPLE_OF_16 x5, .Linvalid_argument

	/*
	 * Save the caller's CPU context in the caller's control block.
	 */
	SWITCHER_SAVE c29, start_label=switcher_cocall_save_start, \
	    end_label=switcher_cocall_save_end

	/*
	 * Save the data transfer args.
	 */
	str	c5, SCB_INBUF(c29)
	str	x6, SCB_INLEN(c29)

	/*
	 * Unseal the callee's control block.
	 */
	ldr	c8, SCB_TARGET_UNSEALCAP(c29)
	unseal	c8, c2, c8		/* Unseal the callee control block */

	/*
	 * Return EINVAL if the target is not a capability sealed with the type
	 * of a callee control block.  Unsealing such a target does not trap,
	 * but gives an untagged capability.
	 */
	gctag	x10, c8
	cbz	x10, .Linvalid_target

	/*
	 * Save the capability to the callee's control block in the caller
	 * context.  Clear the target-failed mark, so that a mark left by an
	 * earlier cocall cannot fail this one.
	 */
	str	c8, SCB_TARGET_SCB(c29)
	str	wzr, SCB_TARGET_FAILED(c29)
.Ltake_lock:
	/*
	 * Save the capability to the caller's control block in the callee
	 * context.  This also serves as the callee's spinlock.  The
	 * exclusive pair stops two callers on different CPUs from both
	 * taking it.  The load-acquire pairs with the store-release that
	 * frees the spinlock in coaccept, so we read the callee's context
	 * only after the callee has saved it.  The store-release also
	 * means that the callee's reply, which takes our SCB's address
	 * from the lock, sees the registers saved above, even if the
	 * reply runs on another CPU.
	 */
SWITCHER_LABEL(switcher_cocall_lock_start)
	ldaxr	c9, SCB_CALLER_SCB(c8)
	gctag	x10, c9
	cbnz	x10, .Llock_busy
	stlxr	w11, c29, SCB_CALLER_SCB(c8)
SWITCHER_LABEL(switcher_cocall_lock_end)
	cbnz	w11, .Ltake_lock

	/*
	 * Put the caller cookie (caller's data capability with the tag
	 * stripped off) where the callee wants it.
	 */
	ldr	c13, SCB_COOKIEP(c8)
	cbz	x13, .Lcookie_done
	clrtag	c1, c1
SWITCHER_LABEL(switcher_cocall_cookie_start)
	str	c1, [c13]
SWITCHER_LABEL(switcher_cocall_cookie_end)
.Lcookie_done:

	/*
	 * Copy the caller's output buffer into the callee's input buffer.
	 */
	SWITCHER_COPY c8, c3, x4, x14, \
	    start_label=switcher_cocall_copy_start, \
	    store_label=switcher_cocall_copy_store, \
	    end_label=switcher_cocall_copy_end

	/*
	 * Restore the callee's context.
	 */
	SWITCHER_RESTORE c8

	/*
	 * The callee's code is now running on this thread, so update the guest
	 * field of the thread's SCB, and copy the caller's runner field to the
	 * callee's.  The switcher holds the caller's SCB, which is not
	 * necessarily the thread's (the caller's code may be running as a guest
	 * on another process's thread), so it uses the runner field, which
	 * points to the thread's SCB.
	 */
	ldr	c12, SCB_RUNNER_SCB(c29)
	str	c8, SCB_GUEST_SCB(c12)
	str	c12, SCB_RUNNER_SCB(c8)

	SWITCHER_CLEAR_ERROR_FLAG
	mov	x0, x14
.Lreturn:
	SWITCHER_RETURN

.Linvalid_argument:
.Linvalid_target:
	mov	x0, #EINVAL
	SWITCHER_SET_ERROR_FLAG
	b	.Lreturn

.Llock_busy:
	/*
	 * The spinlock is already taken.  Or is it?
	 */
	gclen	x10, c9

	/*
	 * It is, go around.
	 */
	cbnz	x10, .Ltake_lock

	/*
	 * No: length zero means we need to return error encoded as offset.
	 */
	clrex		/* Do not return to user code with the monitor armed */
	gcoff	x0, c9
	SWITCHER_SET_ERROR_FLAG
	b	.Lreturn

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
	mov	x0, #ENOLINK
	SWITCHER_SET_ERROR_FLAG
	b	.Lreturn

SWITCHER_LABEL(switcher_cocall_lock_onfault)
	/*
	 * The kernel resumes here when taking the lock faults because the
	 * callee's SCB is not mapped, such as when this process inherited the
	 * target across fork().  The caller's registers are still its own, so
	 * the only undo is to clear scb_target_scb, which would otherwise keep
	 * pointing to an unmapped SCB.
	 */
	str	czr, SCB_TARGET_SCB(c29)
	mov	x0, #ENOLINK
	SWITCHER_SET_ERROR_FLAG
	b	.Lreturn

SWITCHER_LABEL(switcher_cocall_callee_onfault)
	/*
	 * The kernel resumes here, with an errno in x0, when the store through
	 * the callee's cookie pointer, or into its input buffer, faults.  Both
	 * are the callee's, so switch to the callee as a successful cocall
	 * does, but return the errno from its coaccept().  This cocall keeps
	 * the callee's lock and waits.  The callee never received this cocall,
	 * so mark it, and the callee's next coaccept() fails it instead of
	 * replying.
	 */
	mov	w9, #1
	str	w9, SCB_TARGET_FAILED(c29)

	SWITCHER_RESTORE c8
	ldr	c12, SCB_RUNNER_SCB(c29)
	str	c8, SCB_GUEST_SCB(c12)
	str	c12, SCB_RUNNER_SCB(c8)

	SWITCHER_SET_ERROR_FLAG
	b	.Lreturn

SWITCHER_LABEL(switcher_cocall_copy_onfault)
	/*
	 * The kernel resumes here, with an errno in x0, when the copy loop's
	 * load from the caller's output buffer faults.  c29 still points to the
	 * caller's SCB.
	 */

	/*
	 * Release the callee's lock, but leave this cocall's cookie and partial
	 * copy.  They are the callee's memory, and mean nothing to it until a
	 * cocall succeeds and writes them again.
	 */
	ldr	c9, SCB_TARGET_SCB(c29)
	stlr	czr, SCB_CALLER_SCB(c9)

	/* Clear state in the caller's scb. */
	str	czr, SCB_TARGET_SCB(c29)

	SWITCHER_SET_ERROR_FLAG
	b	.Lreturn

END(switcher_cocall)

eswitcher_cocall:
	.data
	.align	3
	.globl szswitcher_cocall
	.type szswitcher_cocall,@object
szswitcher_cocall:
	.long eswitcher_cocall - switcher_cocall
	.size szswitcher_cocall, . - szswitcher_cocall

GNU_PROPERTY_AARCH64_FEATURE_1_NOTE(GNU_PROPERTY_AARCH64_FEATURE_1_VAL)
