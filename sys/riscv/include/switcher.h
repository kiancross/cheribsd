/*-
 * Copyright (c) 2018 Edward Tomasz Napierala <trasz@FreeBSD.org>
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
 *
 * $FreeBSD$
 */

#ifndef _MACHINE_SWITCHER_H_
#define _MACHINE_SWITCHER_H_

/*
 * Operands that address the fields of struct switchercb through base
 * register X, for the switcher assembly.  The offsets come from
 * genassym.c.  SCB_CALLER_SCB is a plain 0(X) because clr.c and csc.c
 * take no offset.
 */
#define	SCB_CALLER_SCB(X)	0(X)
#define	SCB_TARGET_SCB(X)	SCB_TARGET_SCB_OFF(X)
#define	SCB_TARGET_FAILED(X)	SCB_TARGET_FAILED_OFF(X)
#define	SCB_GUEST_SCB(X)	SCB_GUEST_SCB_OFF(X)
#define	SCB_RUNNER_SCB(X)	SCB_RUNNER_SCB_OFF(X)
#define	SCB_TARGET_UNSEALCAP(X)	SCB_TARGET_UNSEALCAP_OFF(X)
#define	SCB_CSP(X)		SCB_CSP_OFF(X)
#define	SCB_CRA(X)		SCB_CRA_OFF(X)
#define	SCB_FCSR(X)		SCB_FCSR_OFF(X)
#define	SCB_INBUF(X)		SCB_INBUF_OFF(X)
#define	SCB_INLEN(X)		SCB_INLEN_OFF(X)
#define	SCB_COOKIEP(X)		SCB_COOKIEP_OFF(X)

#ifdef LOCORE
#define	SWITCHER_ENTRY(sym)					\
	.text; .globl sym; .type sym,@object; .align 4; sym: .cfi_startproc

/* A point in the switcher that the kernel looks up by name. */
#define	SWITCHER_LABEL(x)					\
	.globl x; .type x,@object; x:

/*
 * The macros below overwrite only the scratch registers (t1-t5) and their
 * outputs, so a switcher can not rely on said registers keeping their values
 * across a macro.
 */

	.macro	BRANCH_IF_NOT_MULTIPLE_OF_16 reg, label
	andi	t1, \reg, 15
	bnez	t1, \label
	.endm

/*
 * Save the stack pointer, the return address, and fcsr in the SCB at scb.
 *
 * If start_label and end_label are given, define them as global labels around
 * the first store, the save's first access to the SCB, so that it can have a
 * fault window.
 */
	.macro	SWITCHER_SAVE scb, start_label=, end_label=
	.ifnb \start_label
SWITCHER_LABEL(\start_label)
	.endif
	csc	csp, SCB_CSP(\scb)
	.ifnb \end_label
SWITCHER_LABEL(\end_label)
	.endif
	csc	cra, SCB_CRA(\scb)
	frcsr	t1
	csd	t1, SCB_FCSR(\scb)
	.endm

/*
 * Restore the stack pointer, the return address, and fcsr that the switcher
 * saved in the SCB at scb.
 */
	.macro	SWITCHER_RESTORE scb
	clc	csp, SCB_CSP(\scb)
	clc	cra, SCB_CRA(\scb)
	cld	t1, SCB_FCSR(\scb)
	fscsr	t1
	.endm

/*
 * Copy outlen bytes from the sender's output buffer (outbuf) into the
 * receiver's input buffer (scb_inbuf of the SCB at scb), at most that which the
 * input buffer holds (scb_inlen).  Leave the byte count in copied.  Both
 * lengths must be multiples of 16, and both buffers 16-byte aligned, which
 * the switcher checks on entry.
 *
 * If start_label and end_label are given, define them as global labels around
 * the copy loop.  If store_label is given, define it as a global label between
 * the load and the store, so that each can have its own fault window.
 */
	.macro	SWITCHER_COPY scb, outbuf, outlen, copied, start_label=, \
	    end_label=, store_label=
	cmove	ct1, \outbuf
	clc	ct4, SCB_INBUF(\scb)
	cld	t5, SCB_INLEN(\scb)

	mv	\copied, t5
	bgeu	\outlen, t5, .Lcopy_test
	mv	t5, \outlen
	mv	\copied, \outlen
	j	.Lcopy_test

	.ifnb \start_label
SWITCHER_LABEL(\start_label)
	.endif
.Lcopy_loop:
	clc	ct2, 0(ct1)
	.ifnb \store_label
SWITCHER_LABEL(\store_label)
	.endif
	csc	ct2, 0(ct4)
	cincoffset	ct1, ct1, CHERICAP_SIZE
	cincoffset	ct4, ct4, CHERICAP_SIZE
	addi	t5, t5, -CHERICAP_SIZE
.Lcopy_test:
	bnez	t5, .Lcopy_loop
	.ifnb \end_label
SWITCHER_LABEL(\end_label)
	.endif
	.endm

/* The libc stub returns a0 as an errno when t0 is non-zero. */
	.macro	SWITCHER_SET_ERROR_FLAG
	li	t0, 1
	.endm

	.macro	SWITCHER_CLEAR_ERROR_FLAG
	li	t0, 0
	.endm

/*
 * Zero every register that could leak another process's values, and return.
 * Leave a0 and t0, which hold the return value and the error flag, and ra,
 * sp, and fcsr, which have already been set to the values of the code we
 * return to.
 *
 * XXX: We should use cclear here, but until it's supported in QEMU, zero
 * the registers one by one.
 */
	.macro	SWITCHER_RETURN
	li	x3, 0
	li	x4, 0
	li	x6, 0
	li	x7, 0
	li	x8, 0
	li	x9, 0
	li	x11, 0
	li	x12, 0
	li	x13, 0
	li	x14, 0
	li	x15, 0
	li	x16, 0
	li	x17, 0
	li	x18, 0
	li	x19, 0
	li	x20, 0
	li	x21, 0
	li	x22, 0
	li	x23, 0
	li	x24, 0
	li	x25, 0
	li	x26, 0
	li	x27, 0
	li	x28, 0
	li	x29, 0
	li	x30, 0
	li	x31, 0

	fmv.d.x	f0, zero
	fmv.d.x	f1, zero
	fmv.d.x	f2, zero
	fmv.d.x	f3, zero
	fmv.d.x	f4, zero
	fmv.d.x	f5, zero
	fmv.d.x	f6, zero
	fmv.d.x	f7, zero
	fmv.d.x	f8, zero
	fmv.d.x	f9, zero
	fmv.d.x	f10, zero
	fmv.d.x	f11, zero
	fmv.d.x	f12, zero
	fmv.d.x	f13, zero
	fmv.d.x	f14, zero
	fmv.d.x	f15, zero
	fmv.d.x	f16, zero
	fmv.d.x	f17, zero
	fmv.d.x	f18, zero
	fmv.d.x	f19, zero
	fmv.d.x	f20, zero
	fmv.d.x	f21, zero
	fmv.d.x	f22, zero
	fmv.d.x	f23, zero
	fmv.d.x	f24, zero
	fmv.d.x	f25, zero
	fmv.d.x	f26, zero
	fmv.d.x	f27, zero
	fmv.d.x	f28, zero
	fmv.d.x	f29, zero
	fmv.d.x	f30, zero
	fmv.d.x	f31, zero

	cret
	.endm
#endif /* LOCORE */

#endif /* !_MACHINE_SWITCHER_H_ */
