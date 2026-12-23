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
 */

#include <sys/cdefs.h>
__FBSDID("$FreeBSD$");

#include "opt_ddb.h"

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/fail.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/kernel.h>
#include <sys/limits.h>
#include <sys/mman.h>
#include <sys/proc.h>
#include <sys/signalvar.h>
#include <sys/sx.h>
#include <sys/syscall.h>
#include <sys/syscallsubr.h>
#include <sys/sysent.h>
#include <sys/sysproto.h>
#include <sys/unistd.h>

#if __has_feature(capabilities)

#include <cheri/cheri.h>
#include <cheri/cheric.h>

#include <vm/vm.h>
#include <vm/vm_param.h>
#include <vm/vm_extern.h>
#include <vm/vm_page.h>
#include <vm/vm_pageout.h>
#include <vm/vm_map.h>

#include <machine/md_var.h>
#include <machine/pcb.h>
#ifdef VFP
#include <machine/vfp.h>
#endif
#ifdef __riscv
#include <machine/fpe.h>
#endif

#ifdef DDB
#include <ddb/ddb.h>
#include <sys/kdb.h>
#endif

/*
 * Capability used to seal capability pairs returned by cosetup(2).
 */
void * __capability	switcher_entry_sealcap = (void * __capability)-1;

/*
 * Capability used to seal capabilities returned by coregister(2)/colookup(2).
 */
void * __capability	switcher_target_sealcap = (void * __capability)-1;

/*
 * Capability used to seal capabilities returned by capfromfd(2).
 */
void * __capability	capfd_sealcap = (void * __capability)-1;

/*
 * Locking key for struct switchercb, which each architecture defines in
 * <machine/proc.h>.  The switcher runs in userspace, where it cannot take a
 * kernel lock.  Instead, each field other than the lock has only one writer at
 * a time, and its letter defines who that is:
 *
 *      c - Constant once setup_scb() has written it.
 *
 *      h - Written only by the kernel, in setup_scb(), at thread exit, and in
 *          execve(2).
 *
 *      o - Written only while this SCB's code is in a cocall, a coaccept, or a
 *          syscall.  The code is in only one of these at a time.  A callee
 *          writes these fields too, as it replies to the code's cocall.
 *
 *      g - Written only on this SCB's home thread, by the kernel as it sends
 *          that thread's own code home, which it does only while the thread
 *          sleeps in covacate(2), or by execve(2) once the thread is stopped.
 *
 *      r - Written only by whatever moves this SCB's code: the switcher when
 *          it switches to that code, or the kernel when it sends that code
 *          home.
 *
 *      l - The callee's spinlock, which several writers share:
 *
 *          - A cocall takes it with an atomic store-conditional when it is
 *            NULL, and releases it if its copy faults.
 *
 *          - This SCB's code opens it in coaccept(), and releases it with a
 *            store that later takers see.
 *
 *          - The kernel stores errnos in it.
 *
 * setup_scb() initialises every field before any capability to the SCB reaches
 * userspace, so no other writer can run while it does.
 */

struct sx		switcher_lock;

#define	SWITCHER_LOCK()		sx_xlock(&switcher_lock)
#define	SWITCHER_UNLOCK()	sx_xunlock(&switcher_lock)

#define	COVACATE_WCHAN(td)	(&(td)->td_scb)
#define	VACATE_WCHAN(hometd)	((const void *)(hometd))

/* Sleep for at most about 10 ms between retries. */
#define	VACATE_SLEEP_TICKS	(hz / 100)

/*
 * Like KASSERT, for a state that a process can reach only because part of the
 * colocation design is not built yet.  If exp is false, print msg and kill p
 * instead of panicking the kernel.
 *
 * Unlike KASSERT, it is compiled in without INVARIANTS and returns after a
 * failure; its value is exp.  The caller must not hold p's process lock.
 */
#define	KASSERT_PROC(exp, p, msg)					\
	(__predict_true(exp) ? true :					\
	    (printf msg, kassert_proc_kill(p), false))

static void
kassert_proc_kill(struct proc *p)
{

	PROC_LOCK(p);
	killproc(p, "colocation assertion failed");
	PROC_UNLOCK(p);
}

static int colocation_debug;
SYSCTL_INT(_debug, OID_AUTO, colocation_debug, CTLFLAG_RWTUN,
    &colocation_debug, 0, "Enable process colocation debugging");
static int counregister_on_exit = 1;
SYSCTL_INT(_debug, OID_AUTO, counregister_on_exit, CTLFLAG_RWTUN,
    &counregister_on_exit, 0, "Remove dead conames on thread exit");

bool allow_colookup = true;
SYSCTL_BOOL(_security_bsd, OID_AUTO, allow_colookup, CTLFLAG_RWTUN,
    &allow_colookup, 0,
    "Deny colookup(2) use by returning ENOSYS");

#ifdef DDB
static int kdb_on_switcher_trap;
SYSCTL_INT(_debug, OID_AUTO, kdb_on_switcher_trap, CTLFLAG_RWTUN,
    &kdb_on_switcher_trap, 0, "Enter ddb(4) on switcher traps");
static int kdb_on_vacate;
SYSCTL_INT(_debug, OID_AUTO, kdb_on_vacate, CTLFLAG_RWTUN,
    &kdb_on_vacate, 0, "Enter ddb(4) on vacate");
#endif

#define	COLOCATION_DEBUG(X, ...)					\
	do {								\
		if (colocation_debug > 0)				\
			printf("%s: " X "\n", __func__, ## __VA_ARGS__);\
	} while (0)

static void
colocation_startup(void)
{

	sx_init(&switcher_lock, "switchersx");
}
SYSINIT(colocation_startup, SI_SUB_CPU, SI_ORDER_FIRST, colocation_startup,
    NULL);

void
colocation_cleanup(struct thread *td)
{
	td->td_scb = NULL;
}

/*
 * Return true if a thread of p has an SCB.  A thread's td_scb is set by that
 * thread, and cleared by it or by execve(2) once the thread is stopped, so the
 * caller must have stopped p's other threads.
 */
bool
colocation_proc_has_scb(struct proc *p)
{
	struct thread *td;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	FOREACH_THREAD_IN_PROC(p, td) {
		if (td->td_scb != NULL)
			return (true);
	}

	return (false);
}

static void
colocation_copyin_scb(const struct switchercb * __capability scbcap,
    struct switchercb *scbp)
{
	int error __diagused;

	KASSERT(scbcap != NULL, ("%s: NULL addr", __func__));

	error = copyincap(scbcap, scbp, sizeof(*scbp));
	KASSERT(error == 0, ("%s: copyincap from %#lp failed with error %d\n",
	    __func__, scbcap, error));
}

/*
 * Return the home thread of the SCB that scbcap points to, or NULL if that
 * thread has exited or its process has called execve(2).  If the caller holds
 * switcher_lock, the thread cannot finish exiting until the caller releases the
 * lock.
 */
static struct thread *
colocation_scb_home_td(const struct switchercb * __capability scbcap)
{
	struct switchercb scb;

	colocation_copyin_scb(scbcap, &scb);
	return ((__cheri_fromcap struct thread *)scb.scb_home_td);
}

static bool
colocation_fetch_scb(struct thread *td, struct switchercb *scbp)
{
	if (td->td_scb == NULL) {
		/*
		 * We've never called cosetup(2).
		 */
		return (false);
	}

	colocation_copyin_scb(td->td_scb, scbp);

	return (true);
}

static void
colocation_sucap(void * __capability addr, const void * __capability value)
{
	int error __diagused;

	error = sucap(addr, (intcap_t)value);
	KASSERT(error == 0, ("%s: sucap to %#lp failed", __func__, addr));
}

/*
 * Set *callercapp to a capability to the SCB of the caller whose cocall td is
 * serving, and return true.  Return false if td is not serving a cocall.
 */
static bool
colocation_fetch_caller_cap(struct thread *td,
    struct switchercb * __capability *callercapp)
{
	struct switchercb scb;

	if (td->td_scb == NULL) {
		/*
		 * We've never called cosetup(2).
		 */
		COLOCATION_DEBUG("never called cosetup");
		return (false);
	}

	colocation_copyin_scb(td->td_scb, &scb);

	if (cheri_gettag(scb.scb_caller_scb) == 0 ||
	    cheri_getlen(scb.scb_caller_scb) == 0) {
		/*
		 * Not in cocall.
		 */
		COLOCATION_DEBUG("not in cocall (caller_scb %#lp tag %d, len %zd)",
		   scb.scb_caller_scb,
		   cheri_gettag(scb.scb_caller_scb),
		   cheri_getlen(scb.scb_caller_scb));
		return (false);
	}

	*callercapp = scb.scb_caller_scb;
	return (true);
}

static bool
colocation_fetch_caller_scb(struct thread *td, struct switchercb *scbp)
{
	struct switchercb * __capability callercap;

	if (!colocation_fetch_caller_cap(td, &callercap))
		return (false);

	colocation_copyin_scb(callercap, scbp);

	return (true);
}

static bool
colocation_fetch_target_scb(struct thread *td, struct switchercb *scbp)
{
	if (td->td_scb == NULL) {
		/*
		 * We've never called cosetup(2).
		 */
		return (false);
	}

	colocation_copyin_scb(td->td_scb, scbp);

	if (cheri_gettag(scbp->scb_target_scb) == 0 ||
	    cheri_getlen(scbp->scb_target_scb) == 0) {
		/*
		 * Not in cocall.
		 */
		return (false);
	}

	colocation_copyin_scb(scbp->scb_target_scb, scbp);

	return (true);
}

static void * __capability
errno_cap(int error)
{

	return (cheri_capability_build_user_rwx_unchecked(0, 0, 0, error));
}

/*
 * Set *guestcapp to a capability to the SCB of td's guest, or to NULL if td
 * has no guest, and return true.  If td's SCB cannot be read, kill td's
 * process and return false.
 *
 * Copying in the whole SCB on every syscall nearly doubles the cost of a
 * cheap one, such as getppid(2), so read only the guest field.  No process
 * can unmap or mprotect(2) its SCB, whose page is wired, so the read fails
 * only through a kernel bug.  td may then be running a guest's code, whose
 * syscalls must not run as td's process.
 */
static bool
colocation_fetch_guest_cap(struct thread *td,
    struct switchercb * __capability *guestcapp)
{
	struct switchercb * __capability tdcap;
	struct switchercb * __capability guestcap;
	int error;

	tdcap = td->td_scb;
	if (tdcap == NULL) {
		*guestcapp = NULL;
		return (true);
	}

	error = fuecap(&tdcap->scb_guest_scb, (intcap_t *)&guestcap);
	if (!KASSERT_PROC(error == 0, td->td_proc,
	    ("%s: fuecap from %#lp failed\n", __func__, &tdcap->scb_guest_scb)))
		return (false);

	if (guestcap == tdcap)
		guestcap = NULL;

	*guestcapp = guestcap;
	return (true);
}

/*
 * Return the home thread of td's guest.  Return NULL if td has no guest, if
 * the guest's home thread is gone (it has exited, or its process has called
 * execve(2)), or if td's SCB cannot be read (td's process is then killed).
 *
 * XXX: a guest's home thread can exit while the guest's code runs on td,
 * because nothing yet sends that code home first.  Until something does, the
 * NULL lets ast_sig() act on td's signals that have no handler, and
 * trapsignal() send faults to td's process.
 */
struct thread *
colocation_guest_home(struct thread *td)
{
	struct switchercb * __capability guestcap;

	if (!colocation_fetch_guest_cap(td, &guestcap))
		return (NULL);

	if (guestcap == NULL)
		return (NULL);

	return (colocation_scb_home_td(guestcap));
}

void
colocation_thread_exit(struct thread *td)
{
	struct vmspace *vmspace;
	struct coname *con, *con_temp;
	void * __capability target;
	struct switchercb * __capability tdcap;

	tdcap = td->td_scb;
	if (tdcap == NULL)
		return;

	if (counregister_on_exit) {
		target = cheri_seal(tdcap, switcher_target_sealcap);

		vmspace = td->td_proc->p_vmspace;

		vm_map_lock(&vmspace->vm_map);

		LIST_FOREACH_SAFE(con, &vmspace->vm_conames, c_next, con_temp) {
			if (con->c_value == target) {
				LIST_REMOVE(con, c_next);
				coname_free(con);
			}
		}

		vm_map_unlock(&vmspace->vm_map);
	}

	COLOCATION_DEBUG("terminating thread %p, scb %lp", td, tdcap);

	/*
	 * Set scb_caller_scb to a special "null" capability, so that cocall(2)
	 * can see that the callee has gone.
	 *
	 * XXX: this is a plain store into the lock.  This SCB's code may still
	 * run on another thread, where its coaccept can overwrite ENOLINK, and
	 * the store can overwrite the capability of a caller that still waits.
	 */
	colocation_sucap(&tdcap->scb_caller_scb, errno_cap(ENOLINK));

	/*
	 * Once td has exited, a new thread, perhaps in another process, can
	 * reuse td's structure.  Clear scb_home_td under switcher_lock, so that
	 * a reader holding the lock never acts on that new thread in place of
	 * td.  At execve(2), the calling thread lives on and runs the new
	 * program, so the clear also stops colocation_vacate() from putting the
	 * old program's code on it.
	 */
	SWITCHER_LOCK();
	colocation_sucap(&tdcap->scb_home_td, NULL);
	SWITCHER_UNLOCK();

	colocation_sucap(&tdcap->scb_guest_scb, NULL);

	td->td_scb = NULL;
}

/*
 * The user state of a process's code: the registers that the kernel saves for
 * that code when the code enters the kernel.  Every move that the kernel makes
 * of code from one thread to another goes through colocation_get_user_state()
 * and colocation_set_user_state(), so that a new piece needs adding only here.
 *
 * The switcher does not switch CTPIDRRO_EL0 or CID_EL0, so a guest runs with
 * its runner's, and they stay with the thread.
 */
struct colocation_user_state {
	struct trapframe	us_frame;
#ifdef VFP
	struct vfpstate		us_vfp;
#endif
#ifdef __aarch64__
	uintcap_t		us_tls;		/* CTPIDR_EL0 */
	uintcap_t		us_rcsp;	/* RCSP_EL0 */
	uintcap_t		us_rctpidr;	/* RCTPIDR_EL0 */
	uintcap_t		us_rddc;	/* RDDC_EL0 */
#endif
#ifdef __riscv
	uint64_t		us_fpregs[32][2];
	uint64_t		us_fcsr;
	uint64_t		us_fpflags;	/* PCB_FP_STARTED or 0 */
#endif
};

/*
 * Read the user state of td's code.  td is the current thread, so that state
 * can still be in the CPU's registers.
 */
static void
colocation_get_user_state(struct thread *td, struct colocation_user_state *us)
{

	KASSERT(td == curthread, ("%s: td %p is not curthread", __func__, td));

	us->us_frame = *td->td_frame;

#ifdef VFP
	KASSERT((td->td_pcb->pcb_fpflags & PCB_FP_SVEVALID) == 0,
	    ("%s: td %p has SVE state, which the user state leaves out",
	    __func__, td));

	/*
	 * The kernel saves FP state lazily, so td's state may still be in the
	 * registers rather than in the pcb that the copy reads.
	 */
	vfp_save_state(td, td->td_pcb);
	us->us_vfp = *td->td_pcb->pcb_fpusaved;
#endif

#ifdef __aarch64__
	us->us_tls = READ_SPECIALREG_CAP(ctpidr_el0);
	us->us_rcsp = READ_SPECIALREG_CAP(rcsp_el0);
	us->us_rctpidr = READ_SPECIALREG_CAP(rctpidr_el0);
	us->us_rddc = READ_SPECIALREG_CAP(rddc_el0);
#endif

#ifdef __riscv
	us->us_fpflags = td->td_pcb->pcb_fpflags & PCB_FP_USERMASK;
	if ((us->us_fpflags & PCB_FP_STARTED) != 0) {
		/*
		 * td's FP values stay in the CPU's registers until td switches
		 * out, so save them to the pcb first.
		 */
		critical_enter();
		fpe_state_save(td);
		critical_exit();
		memcpy(us->us_fpregs, td->td_pcb->pcb_x,
		    sizeof(us->us_fpregs));
		us->us_fcsr = td->td_pcb->pcb_fcsr;
	} else {
		memset(us->us_fpregs, 0, sizeof(us->us_fpregs));
		us->us_fcsr = 0;
	}
#endif
}

/*
 * Give td the user state us.  td is the current thread, or is asleep and has
 * switched out (so its state is all in memory), with its thread lock held (so
 * it stays asleep).
 */
static void
colocation_set_user_state(struct thread *td,
    const struct colocation_user_state *us)
{
	struct pcb *pcb;

	if (td != curthread) {
		THREAD_LOCK_ASSERT(td, MA_OWNED);
		KASSERT(TD_IS_SLEEPING(td),
		    ("%s: td %p has not switched out", __func__, td));
	}

	pcb = td->td_pcb;
	*td->td_frame = us->us_frame;

#ifdef VFP
	KASSERT((pcb->pcb_fpflags & PCB_FP_SVEVALID) == 0,
	    ("%s: td %p has SVE state, which the user state leaves out",
	    __func__, td));

	/*
	 * Turn off the current thread's FP registers, so that its next use of
	 * FP traps and loads the values below.
	 */
	if (td == curthread) {
		critical_enter();
		vfp_discard(td);
		critical_exit();
	}

	*pcb->pcb_fpusaved = us->us_vfp;

	/*
	 * td's old FP values may still be in the registers of the CPU where td
	 * last used FP.  As an optimisation, vfp_restore_state_common() keeps
	 * those registers, rather than reloading from the pcb, if td next uses
	 * FP on that CPU before any other thread does.  The new values would
	 * then be lost.  UINT_MAX matches no CPU and so forces the reload.
	 */
	pcb->pcb_vfpcpu = UINT_MAX;
#endif

#ifdef __aarch64__
	if (td == curthread) {
		WRITE_SPECIALREG_CAP(ctpidr_el0, us->us_tls);
		WRITE_SPECIALREG_CAP(rcsp_el0, us->us_rcsp);
		WRITE_SPECIALREG_CAP(rctpidr_el0, us->us_rctpidr);
		WRITE_SPECIALREG_CAP(rddc_el0, us->us_rddc);
	} else {
		pcb->pcb_tpidr_el0 = us->us_tls;
		pcb->pcb_rcsp_el0 = us->us_rcsp;
		pcb->pcb_rctpidr_el0 = us->us_rctpidr;
		pcb->pcb_rddc_el0 = us->us_rddc;
	}
#endif

#ifdef __riscv
	/*
	 * XXX: nothing here loads the current thread's FP registers, which stay
	 * in the CPU, so a used FP state must be the one that td has already.
	 */
	KASSERT(td != curthread || (us->us_fpflags & PCB_FP_STARTED) == 0 ||
	    memcmp(pcb->pcb_x, us->us_fpregs, sizeof(pcb->pcb_x)) == 0,
	    ("%s: new FP registers for curthread %p", __func__, td));

	/*
	 * cpu_switch() loads these into the CPU when td next runs, if the FS
	 * field of the frame copied above is not Off.
	 */
	memcpy(pcb->pcb_x, us->us_fpregs, sizeof(pcb->pcb_x));
	pcb->pcb_fcsr = us->us_fcsr;
	pcb->pcb_fpflags = (pcb->pcb_fpflags & ~PCB_FP_USERMASK) |
	    us->us_fpflags;
#endif
}

/*
 * Send the code of td's guest home, so that the syscall the guest is making, or
 * the instruction that faulted or that a signal interrupted, runs on its home
 * thread.  kind says which it is, and guestcap points to the guest's SCB.  The
 * home thread waits in covacate(2) for the guest's code, so swap the two
 * threads' trapframes.  After the swap, the home thread's trapframe holds the
 * guest's syscall or instruction, and td's trapframe holds the home thread's
 * call to covacate(2).  The home thread then wakes and runs the syscall or the
 * instruction, and td enters covacate(2) to wait for its own process's code.
 * The guest's syscall can be covacate(2) itself, which the switcher issues when
 * the guest makes its first coaccept().
 *
 * Return false, without swapping, if the home thread is gone (td's process
 * is then killed) or is not asleep in covacate(2).  In the second case, unless
 * the home thread is on its way to sleep there, first sleep until it enters
 * covacate(2), for at most about 10 ms.
 */
static bool
colocation_vacate(struct thread *td,
    struct switchercb * __capability guestcap, enum colocation_trap_kind kind)
{
	struct colocation_user_state guest;
	struct switchercb * __capability tdcap;
	struct thread *hometd;
	bool queued;
	bool retry_at_once;
	bool vacant;

	/*
	 * Hold switcher_lock, the interlock of covacate(2)'s sleep, so that
	 * hometd sees the swap and the stores to the guest and runner fields as
	 * one step, even if a signal wakes it.
	 */
	SWITCHER_LOCK();
	hometd = colocation_scb_home_td(guestcap);

	if (!KASSERT_PROC(hometd != NULL, td->td_proc,
	    ("%s: the guest's home thread has exited\n", __func__))) {
		SWITCHER_UNLOCK();
		return (false);
	}

	KASSERT(td == colocation_scb_home_td(td->td_scb),
	    ("%s: td %p != scb_home_td %p\n", __func__, td,
	    colocation_scb_home_td(td->td_scb)));

	COLOCATION_DEBUG("vacating td %p, pid %d (%s), switchercb %lp, "
	    "to td %p, pid %d (%s), switchercb %lp",
	    td, td->td_proc->p_pid, td->td_proc->p_comm, td->td_scb,
	    hometd, hometd->td_proc->p_pid, hometd->td_proc->p_comm, hometd->td_scb);

#ifdef DDB
	if (kdb_on_vacate)
		kdb_enter(KDB_WHY_CHERI, "vacate");
#endif

	/*
	 * The swap needs hometd to be asleep in covacate(2), for three reasons:
	 *
	 *  - hometd's trapframe must not be in use.  A running hometd can
	 *    change its trapframe, so the copy taken here could then be stale.
	 *
	 *  - hometd's user state outside its trapframe must be saved in its
	 *    pcb, where colocation_set_user_state() overwrites it.  Until
	 *    hometd switches out, it can still be in the CPU's registers.
	 *
	 *  - The wakeup below must reach hometd.  If hometd had entered
	 *    covacate(2) but were not yet asleep, the wakeup would come before
	 *    the sleep and be lost.
	 *
	 * Holding hometd's thread lock stops anything from waking hometd
	 * between this check and the end of the swap.  If hometd is asleep,
	 * thread_lock() returns only after hometd has switched out.
	 */
	thread_lock(hometd);
	queued = hometd->td_wchan == COVACATE_WCHAN(hometd);
	vacant = queued && TD_IS_SLEEPING(hometd);

	/*
	 * XXX: if hometd hosts a guest, td retries for as long as that guest
	 * stays.
	 */
	if (!vacant) {
		/*
		 * If hometd is on the sleep queue and running, it is on another
		 * CPU, about to switch out or to return for a pending signal,
		 * so td retries at once.  Otherwise, td sleeps until hometd
		 * enters covacate(2) and wakes td.  hometd sends that wakeup
		 * before it goes on the sleep queue, so a hometd that is on the
		 * queue but not running (preempted or stopped) has already sent
		 * it, and td's sleep then ends only at its timeout.
		 */
		retry_at_once = queued && TD_IS_RUNNING(hometd);
		thread_unlock(hometd);
		if (!retry_at_once)
			(void)msleep(VACATE_WCHAN(hometd), &switcher_lock, 0,
			    "vacate", VACATE_SLEEP_TICKS);
		SWITCHER_UNLOCK();
		return (false);
	}

	colocation_get_user_state(td, &guest);
	memcpy(td->td_frame, hometd->td_frame, sizeof(struct trapframe));
	colocation_set_user_state(hometd, &guest);

	/*
	 * covacate(2) returns ERESTART, which moves hometd's PC back 4 bytes,
	 * from just after the guest's syscall instruction onto it.  A fault's
	 * PC is on the faulting instruction, and a signal's on the instruction
	 * it interrupted, so add 4 first, and hometd runs that instruction.
	 */
	if (kind != COLOCATION_TRAP_SYSCALL) {
#if   defined(__riscv)
		hometd->td_frame->tf_sepc += 4;
#elif defined(__aarch64__)
		hometd->td_frame->tf_elr += 4;
#else
#error "what architecture is this?"
#endif
	}
	thread_unlock(hometd);

	/*
	 * A test holds td here, before the stores below, to check that hometd
	 * stays in covacate(2) until they are done.
	 */
	KFAIL_POINT_CODE(DEBUG_FP, colocation_vacate_pre_wakeup,
	    /* do nothing */);

	/* td's thread is now vacant, and the guest's code is home. */
	tdcap = td->td_scb;
	colocation_sucap(&tdcap->scb_guest_scb, NULL);
	colocation_sucap(&guestcap->scb_guest_scb, guestcap);

	/*
	 * XXX: in a guest's first coaccept(), the guest's lock is already open,
	 * so a cocall can switch to the guest's code and set its runner field
	 * before this store overwrites it.
	 */
	colocation_sucap(&guestcap->scb_runner_scb, guestcap);

	wakeup(COVACATE_WCHAN(hometd));
	SWITCHER_UNLOCK();

	/*
	 * After a syscall, continue as usual, but calling covacate(2) instead
	 * of whatever syscall it was.  The cpu_fetch_syscall_args() will fetch
	 * updated arguments from the stack frame.
	 */
#if   defined(__riscv)
	KASSERT(td->td_frame->tf_t[0] == SYS_covacate,
	    ("%s: td_sa.code %ld != SYS_covacate %d; home td_sa.code %ld; td %p, pid %d (%s); home td %p, home pid %d (%s)\n",
	    __func__, (long)td->td_frame->tf_t[0], SYS_covacate, (long)hometd->td_frame->tf_t[0],
	    td, td->td_proc->p_pid, td->td_proc->p_comm,
	    hometd, hometd->td_proc->p_pid, hometd->td_proc->p_comm));
#elif defined(__aarch64__)
	KASSERT(td->td_frame->tf_x[8] == SYS_covacate,
	    ("%s: td_sa.code %ld != SYS_covacate %d; home td_sa.code %ld; td %p, pid %d (%s); home td %p, home pid %d (%s)\n",
	    __func__, (long)td->td_frame->tf_x[8], SYS_covacate, (long)hometd->td_frame->tf_x[8],
	    td, td->td_proc->p_pid, td->td_proc->p_comm,
	    hometd, hometd->td_proc->p_pid, hometd->td_proc->p_comm));
#else
#error "what architecture is this?"
#endif

	/*
	 * After a fault or a signal, no syscall follows, so restart td's call
	 * to covacate(2): td makes the call when it returns to userspace.
	 */
	if (kind != COLOCATION_TRAP_SYSCALL)
		cpu_set_syscall_retval(td, ERESTART);

	return (true);
}

/*
 * Called on each syscall, from trap(), on each fault of a guest's code, from
 * trapsignal(), and for each signal to td's process that needs no handler, from
 * ast_sig().  A guest's syscall or fault on td's thread must be handled on the
 * guest's home thread, as the guest's process, and a signal that ends or stops
 * td must not take the guest's code with it, so send the guest's code home.
 * Return false if the home thread is gone (td's process is then killed) or
 * is not asleep in covacate(2), perhaps after a short sleep, and for a signal
 * while td's PC is in a switcher.  Also return false, and kill td's process, if
 * td's SCB cannot be read.
 */
bool
colocation_vacate_or_sleep(struct thread *td, enum colocation_trap_kind kind)
{
	struct switchercb * __capability guestcap;

	if (!colocation_fetch_guest_cap(td, &guestcap))
		return (false);

	if (guestcap == NULL) {
		/* td hosts no guest. */
		return (true);
	}

	/*
	 * In a switcher, the registers belong partly to td's code and partly to
	 * the guest's, so a signal waits until the PC has left it.
	 */
	if (kind == COLOCATION_TRAP_SIGNAL &&
	    colocation_pc_in_switcher(td, td->td_frame))
		return (false);

	if (!colocation_vacate(td, guestcap, kind))
		return (false);

	/*
	 * td's own code is away, so td must not keep the guest's FP registers,
	 * TLS pointer, and Restricted registers, and needs none of its own: a
	 * handler that runs on td takes what it needs from td's SCB, in
	 * colocation_load_handler_state().  After a fault or a signal, td
	 * returns to user mode, where a handler can run, before covacate(2)
	 * blanks td.  On RISC-V, td's frame after the swap is a blank one, so
	 * its tp is NULL.  FP must be off in that frame, so that td's next use
	 * of FP traps and, with PCB_FP_STARTED clear, starts from zero.
	 */
#ifdef VFP
	vfp_reset_state(td, td->td_pcb);
#endif
#ifdef __riscv
	td->td_pcb->pcb_fpflags &= ~PCB_FP_STARTED;

	/*
	 * A blank frame has FP off, but a debugger that sets the home thread's
	 * FP registers with PT_SETFPREGS while that thread sleeps turns FP on
	 * in its frame, which the swap gives to td.
	 */
	td->td_frame->tf_sstatus &= ~(SSTATUS_SD | SSTATUS_FS_MASK);
#endif
#ifdef __aarch64__
	WRITE_SPECIALREG_CAP(ctpidr_el0, 0);
	WRITE_SPECIALREG_CAP(rcsp_el0, 0);
	WRITE_SPECIALREG_CAP(rctpidr_el0, 0);
	WRITE_SPECIALREG_CAP(rddc_el0, 0);
#endif
	return (true);
}

bool
colocation_pc_in_switcher(struct thread *td, struct trapframe *trapframe)
{
	const struct sysentvec *sv;
	void * __capability pc;
	vm_offset_t addr;

	sv = td->td_proc->p_sysent;
	pc = (void * __capability)TRAPF_PC(trapframe);
	addr = TRAPF_PC(trapframe);

	/*
	 * User code can fault with its PC at a switcher's address without
	 * running the switcher: on Morello, a jump through a capability that
	 * is invalid, or whose bounds exclude its address, faults at the
	 * jump's target.  Apart from the cases in the XXX below, only the
	 * switcher runs there with a valid, unsealed PC in bounds: the one
	 * valid capability to a switcher that user code holds is the sealed one
	 * from cosetup(2), which sigreturn(2) on RISC-V can put in a frame.
	 *
	 * XXX: a signal frame, ptrace(2), and the benchmark ABI can still give
	 * user code an unsealed one.
	 */
	if (!cheri_gettag(pc) || cheri_getsealed(pc) ||
	    !cheri_is_address_inbounds(pc, addr))
		return (false);

	if (addr >= sv->sv_cocall_base && addr < sv->sv_cocall_base + sv->sv_cocall_len)
		return (true);
	if (addr >= sv->sv_coaccept_base && addr < sv->sv_coaccept_base + sv->sv_coaccept_len)
		return (true);
	return (false);
}

void
colocation_debug_switcher_trap(struct thread *td, struct trapframe *trapframe,
    const char *msg)
{

	if (!colocation_pc_in_switcher(td, trapframe))
		return;

	COLOCATION_DEBUG("%s in switcher", msg);
#ifdef DDB
	if (kdb_on_switcher_trap)
		kdb_enter(KDB_WHY_CHERI, msg);
#endif
}

/*
 * Fault windows: ranges of switcher instructions where a bad argument to a
 * cocall or a coaccept can cause a fault.  When a fault's PC is at or after
 * start and before end, the kernel resumes the switcher at resume, which
 * returns an error from the call that passed the argument, instead of sending
 * the process a signal.  Each address is a label in the kernel's copy of the
 * switcher, which exec_sysvec_init() copies into the shared page.
 */
static const struct switcher_fault_window {
	const char	*switcher;
	const char	*start;
	const char	*end;
	const char	*resume;
} switcher_fault_windows[] = {
	{ switcher_cocall, switcher_cocall_save_start,
	    switcher_cocall_save_end, switcher_cocall_save_onfault },
	{ switcher_cocall, switcher_cocall_copy_start,
	    switcher_cocall_copy_store, switcher_cocall_copy_onfault },
	{ switcher_cocall, switcher_cocall_copy_store,
	    switcher_cocall_copy_end, switcher_cocall_callee_onfault },
	{ switcher_cocall, switcher_cocall_lock_start,
	    switcher_cocall_lock_end, switcher_cocall_lock_onfault },
	{ switcher_cocall, switcher_cocall_cookie_start,
	    switcher_cocall_cookie_end, switcher_cocall_callee_onfault },
	{ switcher_coaccept, switcher_coaccept_lock_start,
	    switcher_coaccept_lock_end, switcher_coaccept_lock_onfault },
	{ switcher_coaccept, switcher_coaccept_copy_start,
	    switcher_coaccept_copy_store, switcher_coaccept_callee_onfault },
	{ switcher_coaccept, switcher_coaccept_copy_store,
	    switcher_coaccept_copy_end, switcher_coaccept_caller_onfault },
};

/*
 * Return the address at which sv's shared page holds label, a label in the
 * kernel's copy of switcher.
 */
static vm_offset_t
switcher_user_address(const struct sysentvec *sv, const char *switcher,
    const char *label)
{
	vm_offset_t base;

	if (switcher == switcher_cocall)
		base = sv->sv_cocall_base;
	else
		base = sv->sv_coaccept_base;
	return (base + (label - switcher));
}

/*
 * Return the address at which sv's shared page holds the coaccept switcher's
 * syscall instruction that calls covacate(2).
 */
static vm_offset_t
switcher_covacate_pc(const struct sysentvec *sv)
{

	return (switcher_user_address(sv, switcher_coaccept,
	    switcher_coaccept_covacate));
}

/*
 * If the fault at trapframe's PC is in a fault window, set the PC to the
 * window's resume label and the first return register to error, and return
 * true.
 */
bool
colocation_switcher_onfault(struct thread *td, struct trapframe *trapframe,
    int error)
{
	const struct switcher_fault_window *w;
	const struct sysentvec *sv;
	vm_offset_t pc, start, end;
	u_int i;

	if (!colocation_pc_in_switcher(td, trapframe))
		return (false);

	sv = td->td_proc->p_sysent;
	pc = TRAPF_PC(trapframe);

	for (i = 0; i < nitems(switcher_fault_windows); i++) {
		w = &switcher_fault_windows[i];
		start = switcher_user_address(sv, w->switcher, w->start);
		end = switcher_user_address(sv, w->switcher, w->end);
		if (pc < start || pc >= end)
			continue;

		/* The PC is the user's PCC: move only its address. */
		TRAPF_PC(trapframe) = cheri_setaddress(TRAPF_PC(trapframe),
		    switcher_user_address(sv, w->switcher, w->resume));
		TRAPF_RETVAL(trapframe) = error;
		return (true);
	}
	return (false);
}

/*
 * Return true if a signal handler must not run on td yet, which is while:
 *
 *  - td's PC is in a switcher.  The handler's signal frame would hold the
 *    switcher's registers, among them unsealed capabilities to SCBs.  The
 *    exception is the coaccept switcher's call to covacate(2), before which
 *    the switcher zeroes its capability to the SCB, so that a callee waiting
 *    for a cocall still gets its signals.
 *
 *  - another process's code is on td.  td holds that code's registers, so the
 *    handler would interrupt that code.
 *
 *  - no code is on td, and td's own code is not waiting in coaccept().  That
 *    code is then in a cocall, which a signal cannot interrupt, or runs on
 *    another thread.  td's frame is blank, and the stack in td's SCB is in
 *    use by that code, so the handler has no stack to run on.
 *
 * ast_sig() calls this on every AST, so read only the SCB fields needed, as
 * colocation_fetch_guest_cap() does.
 */
bool
colocation_handler_must_wait(struct thread *td)
{
	struct switchercb * __capability tdcap;
	struct switchercb * __capability guestcap;
	struct switchercb * __capability lockcap;
	const struct sysentvec *sv;
	vm_offset_t covacate_pc;
	vm_offset_t pc;
	int error;

	sv = td->td_proc->p_sysent;
	pc = TRAPF_PC(td->td_frame);

	/*
	 * While td is in covacate(2), its PC is just after the switcher's
	 * syscall instruction, and once covacate(2) has returned ERESTART, on
	 * that instruction.
	 */
	covacate_pc = switcher_covacate_pc(sv);
	if (colocation_pc_in_switcher(td, td->td_frame) && pc != covacate_pc &&
	    pc != covacate_pc + 4)
		return (true);

	tdcap = td->td_scb;
	if (tdcap == NULL)
		return (false);

	error = fuecap(&tdcap->scb_guest_scb, (intcap_t *)&guestcap);
	if (!KASSERT_PROC(error == 0, td->td_proc,
	    ("%s: fuecap from %#lp failed\n", __func__, &tdcap->scb_guest_scb)))
		return (false);

	if (guestcap == tdcap)
		return (false);

	if (guestcap != NULL)
		return (true);

	/*
	 * td's lock is open only while td's code waits in coaccept().
	 *
	 * XXX: nothing closes the lock while a handler runs.  A cocall can take
	 * it just after this read, and then runs td's code on the stack that
	 * the handler uses.  If the handler itself makes a cocall, a second
	 * handler can run on td before the reply, on a stack that other code is
	 * using.  Closing the lock before the handler runs would stop both.
	 */
	error = fuecap(&tdcap->scb_caller_scb, (intcap_t *)&lockcap);
	if (!KASSERT_PROC(error == 0, td->td_proc,
	    ("%s: fuecap from %#lp failed\n", __func__,
	    &tdcap->scb_caller_scb)))
		return (false);

	return (cheri_gettag(lockcap) != 0);
}

/*
 * Called by ast_sig() when a signal handler may run on td.  If td's own code
 * waits in coaccept(), td's trapframe is the blank one from covacate(2), and
 * the state of td's code is in td's SCB, where the switcher saved it when the
 * code last entered it.  So give the handler that code's stack pointer, FPCR,
 * FPSR, DDC, TLS pointer, and Restricted registers from there.
 *
 * XXX: on RISC-V, the handler gets only the stack pointer from the SCB.  Its
 * tp, gp, and DDC are NULL, because the SCB does not hold them.  Its fcsr is
 * zero: the SCB holds fcsr, but colocation_set_user_state() cannot load it for
 * the current thread.
 */
void
colocation_load_handler_state(struct thread *td)
{
	struct colocation_user_state us;
	struct switchercb scb;
	const struct sysentvec *sv;
	vm_offset_t covacate_pc;
	vm_offset_t pc;

	if (td->td_scb == NULL)
		return;

	/*
	 * Once a handler runs, the PC is elsewhere, so that a nested signal, or
	 * one after a handler has left with siglongjmp(), keeps the live stack.
	 */
	sv = td->td_proc->p_sysent;
	pc = TRAPF_PC(td->td_frame);
	covacate_pc = switcher_covacate_pc(sv);
	if (pc != covacate_pc && pc != covacate_pc + 4)
		return;

	/* A guest here is td's own code, whose registers are in the frame. */
	colocation_copyin_scb(td->td_scb, &scb);
	if (scb.scb_guest_scb != NULL)
		return;

	colocation_get_user_state(td, &us);
	us.us_frame.tf_sp = (uintcap_t)scb.scb_csp;
#ifdef VFP
	us.us_vfp.vfp_fpcr = (__cheri_addr uint64_t)scb.scb_fpcr;
	us.us_vfp.vfp_fpsr = (__cheri_addr uint64_t)scb.scb_fpsr;
#endif
#ifdef __aarch64__
	us.us_frame.tf_ddc = (uintcap_t)scb.scb_ddc;
	us.us_tls = (uintcap_t)scb.scb_tls;
	us.us_rcsp = (uintcap_t)scb.scb_rcsp;
	us.us_rctpidr = (uintcap_t)scb.scb_rctpidr;
	us.us_rddc = (uintcap_t)scb.scb_rddc;
#endif
	colocation_set_user_state(td, &us);
}

/*
 * Setup the per-thread switcher control block.
 */
static int
setup_scb(struct thread *td)
{
	struct switchercb * __capability tdcap;
	vm_map_t map;
	vm_pointer_t addr;
	int rv;

	KASSERT(td->td_scb == NULL, ("%s: already initialized\n", __func__));

	map = &td->td_proc->p_vmspace->vm_map;

	addr = vm_map_min(map);
	rv = vm_map_find(map, NULL, 0, &addr, PAGE_SIZE, 0, VMFS_OPTIMAL_SPACE,
	    VM_PROT_RW_CAP, VM_PROT_RW_CAP, MAP_DISABLE_COREDUMP |
	    MAP_KERNEL_OWNER);
	if (rv != KERN_SUCCESS) {
		COLOCATION_DEBUG("vm_map_find() failed with rv %d", rv);
		return (ENOMEM);
	}

	/*
	 * Wire the page, so that a swap I/O error cannot fail the kernel's
	 * reads of the SCB.
	 */
	rv = vm_map_wire(map, addr, addr + PAGE_SIZE,
	    VM_MAP_WIRE_SYSTEM | VM_MAP_WIRE_NOHOLES);
	if (rv != KERN_SUCCESS) {
		COLOCATION_DEBUG("vm_map_wire() failed with rv %d", rv);

		/*
		 * vm_map_remove() refuses to remove a kernel-owned entry from
		 * curproc's map.
		 */
		vm_map_lock(map);
		(void)vm_map_delete(map, addr, addr + PAGE_SIZE, false);
		vm_map_unlock(map);
		return (ENOMEM);
	}

#ifdef __CHERI_PURE_CAPABILITY__
	td->td_scb = cheri_andperm((void *)addr, CHERI_CAP_USER_DATA_PERMS);
#else
	td->td_scb = cheri_capability_build_user_data(CHERI_CAP_USER_DATA_PERMS,
	    addr, PAGE_SIZE, 0);
#endif

	/* The new page is zero-filled, so only non-zero fields need a store. */
	tdcap = td->td_scb;
	colocation_sucap(&tdcap->scb_target_unsealcap, switcher_target_sealcap);
	colocation_sucap(&tdcap->scb_home_td,
	    (__cheri_tocap void * __capability)td);
	colocation_sucap(&tdcap->scb_caller_scb, errno_cap(EAGAIN));
	colocation_sucap(&tdcap->scb_guest_scb, tdcap);
	colocation_sucap(&tdcap->scb_runner_scb, tdcap);

	return (0);
}

int
sys__cosetup(struct thread *td, struct _cosetup_args *uap)
{

	return (kern_cosetup(td, uap->what, uap->code, uap->data));
}

static void * __capability
switcher_code_cap(struct thread *td, ptraddr_t base, size_t length)
{
	void * __capability codecap;

	/*
	 * This cannot use cheri_capability_build_user_code() as that
	 * function seals the resulting capability as a sentry.  This
	 * needs to seal the capability via the switcher_entry_sealcap
	 * instead.
	 */
	codecap = cheri_capability_build_user_rwx(CHERI_CAP_USER_CODE_PERMS,
	    base, length, 0);

	/*
	 * XXX: Somehow makes every attempt at ldr/str in the switcher
	 *      fail with capability fault.
	 */
	if (SV_PROC_FLAG(td->td_proc, SV_CHERI))
		codecap = cheri_capmode(codecap);

	return (codecap);
}

int
kern_cosetup(struct thread *td, int what,
    void * __capability * __capability codep,
    void * __capability * __capability datap)
{
	void * __capability codecap;
	void * __capability datacap;
	int error;

	KASSERT(switcher_entry_sealcap != (void * __capability)-1,
             ("%s: uninitialized switcher_entry_sealcap", __func__));
	KASSERT(switcher_target_sealcap != (void * __capability)-1,
             ("%s: uninitialized switcher_target_sealcap", __func__));
	KASSERT(switcher_entry_sealcap != switcher_target_sealcap,
             ("%s: switcher_entry_sealcap == switcher_target_sealcap",
             __func__));

	if (td->td_scb == NULL) {
		error = setup_scb(td);
		if (error != 0)
			return (error);
	}

	switch (what) {
	case COSETUP_COCALL:
		codecap = switcher_code_cap(td,
		    td->td_proc->p_sysent->sv_cocall_base,
		    td->td_proc->p_sysent->sv_cocall_len);
		codecap = cheri_seal(codecap, switcher_entry_sealcap);
		error = sucap(codep, (intcap_t)codecap) == 0 ? 0 : EFAULT;
		if (error != 0)
			return (error);

		datacap = cheri_seal(td->td_scb, switcher_entry_sealcap);
		error = sucap(datap, (intcap_t)datacap) == 0 ? 0 : EFAULT;
		return (error);

	case COSETUP_COACCEPT:
		codecap = switcher_code_cap(td,
		    td->td_proc->p_sysent->sv_coaccept_base,
		    td->td_proc->p_sysent->sv_coaccept_len);
		codecap = cheri_seal(codecap, switcher_entry_sealcap);
		error = sucap(codep, (intcap_t)codecap) == 0 ? 0 : EFAULT;
		if (error != 0)
			return (error);

		datacap = cheri_seal(td->td_scb, switcher_entry_sealcap);
		error = sucap(datap, (intcap_t)datacap) == 0 ? 0 : EFAULT;
		return (error);

	default:
		return (EINVAL);
	}
}

int
sys_coregister(struct thread *td, struct coregister_args *uap)
{

	return (kern_coregister(td, uap->name, uap->cap));
}

int
kern_coregister(struct thread *td, const char * __capability namep,
    void * __capability * __capability capp)
{
	struct vmspace *vmspace;
	struct coname *con;
	char name[PATH_MAX];
	void * __capability target;
	int error;

	vmspace = td->td_proc->p_vmspace;

	if (td->td_scb == NULL) {
		error = setup_scb(td);
		if (error != 0)
			return (error);
	}

	target = cheri_seal(td->td_scb, switcher_target_sealcap);

	if (capp != NULL) {
		error = sucap(capp, (intcap_t)target) == 0 ? 0 : EFAULT;
		if (error != 0)
			return (error);
	}

	if (namep != NULL) {
		error = copyinstr(namep, name, sizeof(name), NULL);
		if (error != 0)
			return (error);

		if (strlen(name) == 0)
			return (EINVAL);

		if (strlen(name) >= PATH_MAX)
			return (ENAMETOOLONG);

		vm_map_lock(&vmspace->vm_map);
		LIST_FOREACH(con, &vmspace->vm_conames, c_next) {
			if (strcmp(name, con->c_name) == 0) {
				vm_map_unlock(&vmspace->vm_map);
				return (EEXIST);
			}
		}

		con = malloc(sizeof(struct coname), M_TEMP, M_WAITOK);
		con->c_name = strdup(name, M_TEMP);
		con->c_value = target;
		LIST_INSERT_HEAD(&vmspace->vm_conames, con, c_next);
		vm_map_unlock(&vmspace->vm_map);
	}

	return (0);
}

int
sys_colookup(struct thread *td, struct colookup_args *uap)
{

	return (kern_colookup(td, uap->name, uap->cap));
}

int
kern_colookup(struct thread *td, const char * __capability namep,
    void * __capability * __capability capp)
{
	struct vmspace *vmspace;
	const struct coname *con;
	intcap_t target;
	char name[PATH_MAX];
	int error;

	if (!allow_colookup)
		return (ENOSYS);

	vmspace = td->td_proc->p_vmspace;

	error = copyinstr(namep, name, sizeof(name), NULL);
	if (error != 0)
		return (error);

	vm_map_lock_read(&vmspace->vm_map);
	LIST_FOREACH(con, &vmspace->vm_conames, c_next) {
		if (strcmp(name, con->c_name) == 0)
			break;
	}

	if (con == NULL) {
		vm_map_unlock_read(&vmspace->vm_map);
		return (ESRCH);
	}

	target = (intcap_t)con->c_value;
	vm_map_unlock_read(&vmspace->vm_map);
	error = sucap(capp, target) == 0 ? 0 : EFAULT;
	return (error);
}

int
sys_cogetcallerpid(struct thread *td, struct cogetcallerpid_args *uap)
{

	return (kern_cogetcallerpid(td, uap->pidp));
}

int
kern_cogetcallerpid(struct thread *td, pid_t * __capability pidp)
{
	struct switchercb * __capability callercap;
	struct thread *callertd;
	bool is_callee;
	pid_t pid;
	int error;

	is_callee = colocation_fetch_caller_cap(td, &callercap);
	if (!is_callee)
		return (ESRCH);

	/*
	 * Hold switcher_lock, so that the caller's thread cannot finish exiting
	 * before its pid has been read.
	 */
	SWITCHER_LOCK();
	callertd = colocation_scb_home_td(callercap);
	if (callertd == NULL) {
		SWITCHER_UNLOCK();
		return (ESRCH);
	}

	pid = callertd->td_proc->p_pid;
	SWITCHER_UNLOCK();

	error = copyout(&pid, pidp, sizeof(pid));

	return (error);
}

/*
 * Give td, which enters covacate(2), a user state that holds no process's
 * registers, only what td needs to call covacate(2) again.  The state of code
 * that waits lives in its SCB, and no code resumes from this frame, so a
 * debugger or a core file does not show an idle callee's stack.
 */
static void
colocation_blank_user_state(struct thread *td)
{
	struct colocation_user_state us;
	const struct sysentvec *sv;
	void * __capability pcc;
	vm_offset_t covacate_pc;
	vm_offset_t covacate_end;

	sv = td->td_proc->p_sysent;
	covacate_pc = switcher_covacate_pc(sv);
	covacate_end = switcher_user_address(sv, switcher_coaccept,
	    switcher_coaccept_covacate_end);
	pcc = cheri_incoffset(switcher_code_cap(td, covacate_pc,
	    covacate_end - covacate_pc), 4);

	memset(&us, 0, sizeof(us));
#if defined(__aarch64__)
	/*
	 * Keep td's interrupt mask (DAIF), in which the kernel sets D on each
	 * return to user mode: sigreturn(2) fails unless the context that a
	 * handler returns to has the same mask as the handler's frame.
	 * trapframe_set_elr() below sets the C64 bit in tf_spsr, so this
	 * assignment comes first; after the call, it would clear that bit.
	 */
	us.us_frame.tf_spsr = td->td_frame->tf_spsr & PSR_DAIF;
	us.us_frame.tf_x[8] = SYS_covacate;
	trapframe_set_elr(&us.us_frame, (uintcap_t)pcc);
#ifdef VFP
	us.us_vfp.vfp_fpcr = VFPCR_INIT;
#endif
#elif defined(__riscv)
	us.us_frame.tf_t[0] = SYS_covacate;
	us.us_frame.tf_sepc = (uintcap_t)pcc;

	/*
	 * Keep the bits that sigreturn(2) checks, and turn FP off, so that td's
	 * next use of FP traps and starts from zero.
	 */
	us.us_frame.tf_sstatus = td->td_frame->tf_sstatus &
	    ~(SSTATUS_SD | SSTATUS_FS_MASK);
#else
#error "what architecture is this?"
#endif
	colocation_set_user_state(td, &us);
}

int
sys_covacate(struct thread *td, struct covacate_args *uap)
{
	return (kern_covacate(td));
}

int
kern_covacate(struct thread *td)
{
	struct switchercb * __capability tdcap;
	const struct sysentvec *sv;

	/*
	 * Only the coaccept switcher calls covacate(2), from the syscall
	 * instruction just before td's PC.  A direct caller's state is in its
	 * frame, which no cocall resumes from, so the caller would sleep for
	 * ever.
	 */
	sv = td->td_proc->p_sysent;
	if (TRAPF_PC(td->td_frame) != switcher_covacate_pc(sv) + 4)
		return (EINVAL);

	colocation_blank_user_state(td);

	KFAIL_POINT_CODE(DEBUG_FP, colocation_covacate_pre_sleep,
	    /* do nothing */);

	SWITCHER_LOCK();

	/*
	 * While td sleeps here, the state of td's own code is saved in td's
	 * SCB, or that code runs on another thread, so no code is on td.
	 */
	tdcap = td->td_scb;
	if (tdcap != NULL)
		colocation_sucap(&tdcap->scb_guest_scb, NULL);

	/*
	 * A thread that tried to send code home to td before td was asleep here
	 * sleeps until this wakeup, and then tries again.
	 */
	wakeup(VACATE_WCHAN(td));

	/*
	 * While td holds back a signal, sleep for at most a clock tick, so that
	 * ast_sig() looks at the signal again: a callee's hold ends when its
	 * code replies to a cocall, which needs no kernel entry.
	 */
	(void)msleep(COVACATE_WCHAN(td), &switcher_lock, PPAUSE | PCATCH,
	    "covacate", (td->td_pflags2 & TDP2_SIGHELD) != 0 ? 1 : 0);
	SWITCHER_UNLOCK();

	/*
	 * After a vacate's swap, td's trapframe holds the syscall or the
	 * faulting instruction of td's code whilst it was a guest.  A signal
	 * can end the sleep above between the swap and the wakeup, and
	 * returning EINTR would then fail the syscall without running it.  This
	 * is harmless for a read(2) that would have blocked and been
	 * interrupted anyway, but wrong for getpid(2), which cannot fail with
	 * EINTR.  After a fault or a signal, EINTR would skip an instruction.
	 * Always return ERESTART, however the sleep ended, so that the syscall
	 * or the instruction runs.
	 *
	 * XXX: as a result, coaccept() never fails with EINTR, even when its
	 * wait is interrupted by a signal whose handler was installed without
	 * SA_RESTART.  An EINTR must resume the callee from the context saved
	 * in its SCB, with its lock closed first.
	 */
	return (ERESTART);
}

/*
 * XXX: These two seem a bit... too simple.  Proceed with caution.
 *
 * XXX: Perhaps we should make sure that both sides are running
 *      in the same address space.  But if they're not, then
 *      there is no way to pass the capability in the first place.
 */
int
sys_capfromfd(struct thread *td, struct capfromfd_args *uap)
{
	void * __capability fcap;
	struct file *fp;
	cap_rights_t rights;
	int error;

	KASSERT(capfd_sealcap != (void * __capability)-1,
             ("%s: uninitialized capfd_sealcap", __func__));
	KASSERT(capfd_sealcap != switcher_entry_sealcap,
             ("%s: capfd_sealcap == switcher_entry_sealcap", __func__));
	KASSERT(capfd_sealcap != switcher_target_sealcap,
             ("%s: capfd_sealcap == switcher_target_sealcap", __func__));

	error = fget(curthread, uap->fd, cap_rights_init_one(&rights, CAP_SOCK_CLIENT), &fp);
	if (error != 0) {
		COLOCATION_DEBUG("fget error %d", error);
		return (error);
	}
	if (!(fp->f_ops->fo_flags & DFLAG_PASSABLE)) {
		COLOCATION_DEBUG("DFLAG_PASSABLE set; returning EOPNOTSUPP");
		fdrop(fp, curthread);
		return (EOPNOTSUPP);
	}

	fcap = (void * __capability)fp;
	fcap = cheri_seal(fcap, capfd_sealcap);
	error = sucap(uap->capp, (intcap_t)fcap) == 0 ? 0 : EFAULT;
	if (error != 0) {
		COLOCATION_DEBUG("sucap error %d", error);
		fdrop(fp, curthread);
		return (error);
	}

	/*
	 * XXX: We never free that fp.  Plan is to use garbage collection
	 *      to reclaim the sealed cap.  In the meantime we could call
	 *      fdrop(9) when the calling process exits, but we would still
	 *      need a mechanism to prevent address reuse for the sealed cap.
	 */

	return (0);
}

int
sys_captofd(struct thread *td, struct captofd_args *uap)
{
	void * __capability fcap;
	struct file *fp;
	int error, fd;

	fcap = uap->cap;

	/*
	 * XXX: We could drop those three checks once we have a non-trapping unseal.
	 */
	if (cheri_gettag(fcap) == 0) {
		COLOCATION_DEBUG("untagged fcap %#lp; returning EINVAL", fcap);
		return (EINVAL);
	}
	if (cheri_getsealed(fcap) == 0) {
		COLOCATION_DEBUG("unsealed fcap %#lp; returning EINVAL", fcap);
		return (EINVAL);
	}
	if (cheri_gettype(fcap) != (long)cheri_getaddress(capfd_sealcap)) {
		COLOCATION_DEBUG("fcap %#lp type %ld != %ld; returning EINVAL",
		    fcap, cheri_gettype(fcap),
		    (long)cheri_getaddress(capfd_sealcap));
		return (EINVAL);
	}

	fcap = cheri_unseal(fcap, capfd_sealcap);
	if (fcap == NULL) {
		/*
		 * XXX: This code path is completely untested
		 *      due to cheri_unseal() trapping.
		 */
		COLOCATION_DEBUG("cheri_unseal failed");
		return (EINVAL);
	}

	fp = (__cheri_fromcap struct file *)fcap;
	error = finstall(td, fp, &fd, 0, NULL);
	if (error != 0) {
		COLOCATION_DEBUG("finstall error %d", error);
		return (error);
	}

	error = copyout(&fd, uap->fdp, sizeof(fd));
	if (error != 0) {
		fdclose(td, fp, fd);
		return (error);
	}

	return (0);
}

#ifdef DDB
static void
db_print_scb(struct thread *td, struct switchercb *scbp)
{

	if (cheri_getlen(scbp->scb_caller_scb) == 0) {
		db_printf(       "    scb_caller_scb:       <errno %lu>\n",
		    cheri_getoffset(scbp->scb_caller_scb));
	} else {
		db_print_cap(td, "    scb_caller_scb:       ",
		    scbp->scb_caller_scb);
	}
	db_print_cap(td, "    scb_target_scb:       ", scbp->scb_target_scb);
	db_printf(       "    scb_target_failed:    %d\n",
	    scbp->scb_target_failed);
	db_print_cap(td, "    scb_home_td:          ", scbp->scb_home_td);
	db_print_cap(td, "    scb_guest_scb:        ", scbp->scb_guest_scb);
	db_print_cap(td, "    scb_runner_scb:       ", scbp->scb_runner_scb);
	db_print_cap(td, "    scb_target_unsealcap: ",
	    scbp->scb_target_unsealcap);
	db_print_cap(td, "    scb_csp:              ", scbp->scb_csp);
	db_print_cap(td, "    scb_cra:              ", scbp->scb_cra);
	db_print_cap(td, "    scb_inbuf:            ", scbp->scb_inbuf);
	db_printf(       "    scb_inlen:            %zu\n", scbp->scb_inlen);
	db_print_cap(td, "    scb_cookiep:          ", scbp->scb_cookiep);
#ifdef __aarch64__
	db_print_cap(td, "    scb_c19:              ", scbp->scb_c19);
	db_print_cap(td, "    scb_c20:              ", scbp->scb_c20);
	db_print_cap(td, "    scb_c21:              ", scbp->scb_c21);
	db_print_cap(td, "    scb_c22:              ", scbp->scb_c22);
	db_print_cap(td, "    scb_c23:              ", scbp->scb_c23);
	db_print_cap(td, "    scb_c24:              ", scbp->scb_c24);
	db_print_cap(td, "    scb_c25:              ", scbp->scb_c25);
	db_print_cap(td, "    scb_c26:              ", scbp->scb_c26);
	db_print_cap(td, "    scb_c27:              ", scbp->scb_c27);
	db_print_cap(td, "    scb_c28:              ", scbp->scb_c28);
	db_print_cap(td, "    scb_tls:              ", scbp->scb_tls);
	db_print_cap(td, "    scb_rcsp:             ", scbp->scb_rcsp);
	db_print_cap(td, "    scb_rctpidr:          ", scbp->scb_rctpidr);
	db_print_cap(td, "    scb_ddc:              ", scbp->scb_ddc);
	db_print_cap(td, "    scb_rddc:             ", scbp->scb_rddc);
#endif
}

void
db_print_td_scb(struct thread *td)
{
	struct switchercb scb;
	bool have_scb;

	have_scb = colocation_fetch_scb(td, &scb);
	if (!have_scb)
		return;

	db_print_scb(td, &scb);
}

/*
 * Return the PID of the process that owns the mapping holding td's
 * userspace stack pointer, or -1 if no mapping holds it.  While a guest
 * runs on td, this is the guest's process, not td's.
 */
static pid_t
db_get_stack_pid(struct thread *td)
{
	vm_map_t map;
	vm_map_entry_t entry;
	vm_offset_t addr;
	boolean_t found;
	pid_t pid;

#if   defined(__riscv)
	addr = __builtin_cheri_address_get(td->td_frame->tf_sp);
//	db_printf("%s: td: %p; td_frame %p; tf_sp: %#lp; csp addr: %lx\n",
//	    __func__, td, td->td_frame,
//	    (void * __capability)td->td_frame->tf_sp, (long)addr);
#elif defined(__aarch64__)
	addr = __builtin_cheri_address_get(td->td_frame->tf_sp);
	db_printf("%s: td: %p; td_frame %p; tf_sp: %#lp; csp addr: %lx\n",
	    __func__, td, td->td_frame,
	    (void * __capability)td->td_frame->tf_sp, (long)addr);
#else
#error "what architecture is this?"
#endif

	map = &td->td_proc->p_vmspace->vm_map;
	vm_map_lock(map);
	found = vm_map_lookup_entry(map, addr, &entry);
	if (found)
		pid = entry->owner;
	else
		pid = -1;
	vm_map_unlock(map);

	return (pid);
}

DB_SHOW_COMMAND(scb, db_show_scb)
{
	struct switchercb scb;
	struct proc *p;
	struct thread *td, *hometd;
	int error;
	bool have_scb, shown_hometd;

	if (have_addr) {
		error = copyincap(___USER_CFROMPTR(addr, userspace_root_cap, false),
		    &scb, sizeof(scb));
		if (error != 0) {
			db_printf("%s: copyincap failed, error %d\n", __func__, error);
			return;
		}
		db_print_scb(NULL, &scb);
	} else {
		td = curthread;
		p = td->td_proc;
		have_scb = colocation_fetch_scb(td, &scb);
		if (!have_scb) {
			db_printf("    no scb\n");
			return;
		}
		db_printf(" switcher control block %#lp for curthread %p, pid %d (%s), stack owned by %d:\n",
		    td->td_scb, td, p->p_pid, p->p_comm, db_get_stack_pid(td));
		db_print_td_scb(td);

		hometd = colocation_guest_home(td);
		shown_hometd = false;

		have_scb = colocation_fetch_caller_scb(td, &scb);
		if (have_scb && scb.scb_home_td != NULL) {
			if (hometd != (__cheri_fromcap struct thread *)scb.scb_home_td) {
				td = (__cheri_fromcap struct thread *)scb.scb_home_td;
				p = td->td_proc;
				db_printf(" caller's SCB %#lp, home thread %p, pid %d (%s), stack owned by %d:\n",
				    td->td_scb, td, p->p_pid, p->p_comm, db_get_stack_pid(td));
			} else {
				td = hometd;
				p = td->td_proc;
				db_printf(" caller's SCB %#lp, home thread %p (the guest's home), pid %d (%s), stack owned by %d:\n",
				    td->td_scb, td, p->p_pid, p->p_comm, db_get_stack_pid(td));
				shown_hometd = true;
			}
			db_print_scb(td, &scb);
		}

		td = curthread;
		have_scb = colocation_fetch_target_scb(td, &scb);
		if (have_scb && scb.scb_home_td != NULL) {
			if (hometd != (__cheri_fromcap struct thread *)scb.scb_home_td) {
				td = (__cheri_fromcap struct thread *)scb.scb_home_td;
				p = td->td_proc;
				db_printf(" callee's SCB %#lp, home thread %p, pid %d (%s), stack owned by %d:\n",
				    td->td_scb, td, p->p_pid, p->p_comm, db_get_stack_pid(td));
			} else {
				td = hometd;
				p = td->td_proc;
				db_printf(" callee's SCB %#lp, home thread %p (the guest's home), pid %d (%s), stack owned by %d:\n",
				    td->td_scb, td, p->p_pid, p->p_comm, db_get_stack_pid(td));
				shown_hometd = true;
			}
			db_print_scb(td, &scb);
		}

		if (!shown_hometd && hometd != NULL) {
			td = hometd;
			p = td->td_proc;
			db_printf(" guest's home thread %p, pid %d (%s), stack owned by %d\n",
			    td, p->p_pid, p->p_comm, db_get_stack_pid(td));
		}
	}
}
#endif /* DDB */
#else /* !__has_feature(capabilities) */
int
sys__cosetup(struct thread *td, struct _cosetup_args *uap)
{
	return (ENOSYS);
}

int
sys_coregister(struct thread *td, struct coregister_args *uap)
{
	return (ENOSYS);
}

int
sys_colookup(struct thread *td, struct colookup_args *uap)
{
	return (ENOSYS);
}

int
sys_covacate(struct thread *td, struct covacate_args *uap)
{
	return (ENOSYS);
}

int
sys_cogetcallerpid(struct thread *td, struct cogetcallerpid_args *uap)
{
	return (ENOSYS);
}

int
sys_capfromfd(struct thread *td, struct capfromfd_args *uap)
{
	return (ENOSYS);
}

int
sys_captofd(struct thread *td, struct captofd_args *uap)
{
	return (ENOSYS);
}

#endif /* __has_feature(capabilities) */
