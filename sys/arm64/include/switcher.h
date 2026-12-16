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
 * genassym.c.  SCB_CALLER_SCB is a plain [X] because ldaxr, stlxr, and
 * stlr take no offset.
 */
#define	SCB_CALLER_SCB(X)	[X]
#define	SCB_TARGET_SCB(X)	[X, #SCB_TARGET_SCB_OFF]
#define	SCB_TARGET_FAILED(X)	[X, #SCB_TARGET_FAILED_OFF]
#define	SCB_GUEST_SCB(X)	[X, #SCB_GUEST_SCB_OFF]
#define	SCB_RUNNER_SCB(X)	[X, #SCB_RUNNER_SCB_OFF]
#define	SCB_TARGET_UNSEALCAP(X)	[X, #SCB_TARGET_UNSEALCAP_OFF]
#define	SCB_Q8(X)		[X, #SCB_Q8_OFF]
#define	SCB_Q9(X)		[X, #SCB_Q9_OFF]
#define	SCB_Q10(X)		[X, #SCB_Q10_OFF]
#define	SCB_Q11(X)		[X, #SCB_Q11_OFF]
#define	SCB_Q12(X)		[X, #SCB_Q12_OFF]
#define	SCB_Q13(X)		[X, #SCB_Q13_OFF]
#define	SCB_Q14(X)		[X, #SCB_Q14_OFF]
#define	SCB_Q15(X)		[X, #SCB_Q15_OFF]
#define	SCB_CSP(X)		[X, #SCB_CSP_OFF]
#define	SCB_CRA(X)		[X, #SCB_CRA_OFF]
#define	SCB_INBUF(X)		[X, #SCB_INBUF_OFF]
#define	SCB_INLEN(X)		[X, #SCB_INLEN_OFF]
#define	SCB_COOKIEP(X)		[X, #SCB_COOKIEP_OFF]
#define	SCB_C19(X)		[X, #SCB_C19_OFF]
#define	SCB_C20(X)		[X, #SCB_C20_OFF]
#define	SCB_C21(X)		[X, #SCB_C21_OFF]
#define	SCB_C22(X)		[X, #SCB_C22_OFF]
#define	SCB_C23(X)		[X, #SCB_C23_OFF]
#define	SCB_C24(X)		[X, #SCB_C24_OFF]
#define	SCB_C25(X)		[X, #SCB_C25_OFF]
#define	SCB_C26(X)		[X, #SCB_C26_OFF]
#define	SCB_C27(X)		[X, #SCB_C27_OFF]
#define	SCB_C28(X)		[X, #SCB_C28_OFF]
#define	SCB_TLS(X)		[X, #SCB_TLS_OFF]
#define	SCB_RCSP(X)		[X, #SCB_RCSP_OFF]
#define	SCB_RCTPIDR(X)		[X, #SCB_RCTPIDR_OFF]
#define	SCB_DDC(X)		[X, #SCB_DDC_OFF]
#define	SCB_RDDC(X)		[X, #SCB_RDDC_OFF]
#define	SCB_FPCR(X)		[X, #SCB_FPCR_OFF]
#define	SCB_FPSR(X)		[X, #SCB_FPSR_OFF]

#ifdef LOCORE
#define	SWITCHER_ENTRY(sym)					\
	.section .rodata; .globl sym; .type sym,@object; .align 4; sym: .cfi_startproc; BTI_C

/* A point in the switcher that the kernel looks up by name. */
#define	SWITCHER_LABEL(x)					\
	.globl x; .type x,@object; x:

/*
 * The macros below overwrite only the scratch registers (x9-x13) and their
 * outputs, so a switcher can not rely on said registers keeping their values
 * across a macro.
 */

	.macro	BRANCH_IF_NOT_MULTIPLE_OF_16 reg, label
	tst	\reg, #15
	b.ne	\label
	.endm

/*
 * Save the context in the SCB at scb: csp, cra, q8-q15, FPCR, FPSR,
 * c19-c28, the TLS pointer, and the registers in which c18n keeps
 * per-thread state.
 *
 * If start_label and end_label are given, define them as global labels around
 * the first store, the save's first access to the SCB, so that it can have a
 * fault window.
 */
	.macro	SWITCHER_SAVE scb, start_label=, end_label=
	mov	c10, csp
	.ifnb \start_label
SWITCHER_LABEL(\start_label)
	.endif
	str	c10, SCB_CSP(\scb)
	.ifnb \end_label
SWITCHER_LABEL(\end_label)
	.endif
	str	c30, SCB_CRA(\scb)

	str	q8, SCB_Q8(\scb)
	str	q9, SCB_Q9(\scb)
	str	q10, SCB_Q10(\scb)
	str	q11, SCB_Q11(\scb)
	str	q12, SCB_Q12(\scb)
	str	q13, SCB_Q13(\scb)
	str	q14, SCB_Q14(\scb)
	str	q15, SCB_Q15(\scb)

	mrs	x10, FPCR
	str	x10, SCB_FPCR(\scb)
	mrs	x10, FPSR
	str	x10, SCB_FPSR(\scb)

	str	c19, SCB_C19(\scb)
	str	c20, SCB_C20(\scb)
	str	c21, SCB_C21(\scb)
	str	c22, SCB_C22(\scb)
	str	c23, SCB_C23(\scb)
	str	c24, SCB_C24(\scb)
	str	c25, SCB_C25(\scb)
	str	c26, SCB_C26(\scb)
	str	c27, SCB_C27(\scb)
	str	c28, SCB_C28(\scb)

	mrs	c10, CTPIDR_EL0
	str	c10, SCB_TLS(\scb)

	/*
	 * Under c18n's purecap ABI, compartment code runs in Restricted mode,
	 * on its own stack pointer and TLS pointer (RCSP_EL0 and RCTPIDR_EL0),
	 * and rtld keeps its trusted stack in DDC.  Under the benchmark ABI,
	 * rtld keeps its trusted stack in RDDC_EL0 and its stack table in
	 * RCTPIDR_EL0.  The switcher runs in Executive mode, where DDC is
	 * DDC_EL0.
	 */
	mrs	c10, RCSP_EL0
	str	c10, SCB_RCSP(\scb)
	mrs	c10, RCTPIDR_EL0
	str	c10, SCB_RCTPIDR(\scb)
	mrs	c10, DDC
	str	c10, SCB_DDC(\scb)
	mrs	c10, RDDC_EL0
	str	c10, SCB_RDDC(\scb)
	.endm

/*
 * Restore the context that the switcher saved in the SCB at scb: csp, cra,
 * q8-q15, FPCR, FPSR, c19-c28, the TLS pointer, and the registers in which
 * c18n keeps per-thread state.
 */
	.macro	SWITCHER_RESTORE scb
	ldr	c10, SCB_CSP(\scb)
	mov	csp, c10
	ldr	c30, SCB_CRA(\scb)

	ldr	q8, SCB_Q8(\scb)
	ldr	q9, SCB_Q9(\scb)
	ldr	q10, SCB_Q10(\scb)
	ldr	q11, SCB_Q11(\scb)
	ldr	q12, SCB_Q12(\scb)
	ldr	q13, SCB_Q13(\scb)
	ldr	q14, SCB_Q14(\scb)
	ldr	q15, SCB_Q15(\scb)

	ldr	x10, SCB_FPCR(\scb)
	msr	FPCR, x10
	ldr	x10, SCB_FPSR(\scb)
	msr	FPSR, x10

	ldr	c19, SCB_C19(\scb)
	ldr	c20, SCB_C20(\scb)
	ldr	c21, SCB_C21(\scb)
	ldr	c22, SCB_C22(\scb)
	ldr	c23, SCB_C23(\scb)
	ldr	c24, SCB_C24(\scb)
	ldr	c25, SCB_C25(\scb)
	ldr	c26, SCB_C26(\scb)
	ldr	c27, SCB_C27(\scb)
	ldr	c28, SCB_C28(\scb)

	ldr	c10, SCB_TLS(\scb)
	msr	CTPIDR_EL0, c10

	ldr	c10, SCB_RCSP(\scb)
	msr	RCSP_EL0, c10
	ldr	c10, SCB_RCTPIDR(\scb)
	msr	RCTPIDR_EL0, c10
	ldr	c10, SCB_DDC(\scb)
	msr	DDC, c10
	ldr	c10, SCB_RDDC(\scb)
	msr	RDDC_EL0, c10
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
	ldr	c12, SCB_INBUF(\scb)
	ldr	x13, SCB_INLEN(\scb)

	cmp	\outlen, x13
	csel	x13, x13, \outlen, hs
	mov	\copied, x13
	b	.Lcopy_test

	.ifnb \start_label
SWITCHER_LABEL(\start_label)
	.endif
.Lcopy_loop:
	add	x13, x13, #-16
	ldr	c11, [\outbuf, x13]
	.ifnb \store_label
SWITCHER_LABEL(\store_label)
	.endif
	str	c11, [c12, x13]
.Lcopy_test:
	cbnz	x13, .Lcopy_loop
	.ifnb \end_label
SWITCHER_LABEL(\end_label)
	.endif
	.endm

/* The libc stub returns x0 as an errno when the carry flag is set. */
	.macro	SWITCHER_SET_ERROR_FLAG
	subs	xzr, xzr, xzr
	.endm

	.macro	SWITCHER_CLEAR_ERROR_FLAG
	adds	xzr, xzr, xzr
	.endm

/*
 * Zero every register that could leak another process's values, or rtld's
 * values to compartment code, and return.  Leave x0, which holds the return
 * value, and x19-x28, x30, csp, q8-q15, FPCR, and FPSR, which have already
 * been set to the values of the code we return to.
 */
	.macro	SWITCHER_RETURN
	mov	x1, 0
	mov	x2, 0
	mov	x3, 0
	mov	x4, 0
	mov	x5, 0
	mov	x6, 0
	mov	x7, 0
	mov	x8, 0
	mov	x9, 0
	mov	x10, 0
	mov	x11, 0
	mov	x12, 0
	mov	x13, 0
	mov	x14, 0
	mov	x15, 0
	mov	x16, 0
	mov	x17, 0
	mov	x18, 0
	mov	x29, 0

	/*
	 * The kernel is built with -mgeneral-regs-only, so that its compiled
	 * code leaves the user's FP and SIMD registers alone, and the assembler
	 * then rejects fmov.  The switchers run in userspace, so allow it here.
	 * A write to dN zeroes all of vN.
	 */
	.arch_extension fp
	fmov	d0, xzr
	fmov	d1, xzr
	fmov	d2, xzr
	fmov	d3, xzr
	fmov	d4, xzr
	fmov	d5, xzr
	fmov	d6, xzr
	fmov	d7, xzr
	fmov	d16, xzr
	fmov	d17, xzr
	fmov	d18, xzr
	fmov	d19, xzr
	fmov	d20, xzr
	fmov	d21, xzr
	fmov	d22, xzr
	fmov	d23, xzr
	fmov	d24, xzr
	fmov	d25, xzr
	fmov	d26, xzr
	fmov	d27, xzr
	fmov	d28, xzr
	fmov	d29, xzr
	fmov	d30, xzr
	fmov	d31, xzr
	.arch_extension nofp

	/*
	 * Under c18n's purecap ABI, the return address is in compartment
	 * code, which lacks the Executive permission.  retr enters
	 * Restricted mode for such an address and stays in Executive mode
	 * for any other; ret and rets would clear the address's tag.
	 */
	retr	c30
	.endm
#endif /* LOCORE */

#endif /* !_MACHINE_SWITCHER_H_ */
