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
 *      h - Written only by the kernel, in setup_scb() and at thread exit.
 *
 *      o - Written only while this SCB's code is in a cocall, a coaccept, or a
 *          syscall.  The code is in only one of these at a time.  A callee
 *          writes these fields too, as it replies to the code's cocall.
 *
 *      g - Written only on this SCB's home thread.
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
 *          - cocall_slow(2) also takes it, but only from a callee waiting in
 *            coaccept_slow(2), which sets it to EPROTOTYPE.  A cocall through
 *            the switcher never takes the lock in that state, and slow calls
 *            take it one at a time, because each holds switcher_lock.
 *
 * setup_scb() initialises every field before any capability to the SCB reaches
 * userspace, so no other writer can run while it does.
 */

struct sx		switcher_lock;

#define	SWITCHER_LOCK()		sx_xlock(&switcher_lock)
#define	SWITCHER_UNLOCK()	sx_xunlock(&switcher_lock)

#define	COVACATE_WCHAN(td)	(&(td)->td_scb)
#define	VACATE_WCHAN(hometd)	((const void *)(hometd))
#define	SLOW_CALL_WCHAN(targetcap)					\
	((__cheri_fromcap const void *)(targetcap))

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
 * Return true if a thread of p has an SCB.  Each thread sets only its own
 * td_scb, so the caller must have stopped p's other threads.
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
 * thread has exited.  If the caller holds switcher_lock, the thread cannot
 * finish exiting until the caller releases the lock.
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

static void
colocation_suword(void * __capability addr, long value)
{
	int error __diagused;

	error = suword(addr, value);
	KASSERT(error == 0, ("%s: suword to %#lp failed", __func__, addr));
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

static void
wakeup_slow_waiters(const void * __capability scbcap, const char *who)
{
	const void *chan;

	chan = SLOW_CALL_WCHAN(scbcap);
	COLOCATION_DEBUG("waking up %s scb %p", who, chan);
	wakeup(chan);
}

static void
wakeup_slow_callers(void)
{

	wakeup_slow_waiters(curthread->td_scb, "callers");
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
 * the guest's home thread has exited, or if td's SCB cannot be read (td's
 * process is then killed).
 *
 * XXX: a guest's home thread can exit while the guest's code runs on td,
 * because nothing yet sends that code home first.  Until something does, the
 * NULL lets ast_sig() deliver td's signals and trapsignal() send faults to
 * td's process.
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

	wakeup_slow_callers();

	COLOCATION_DEBUG("terminating thread %p, scb %lp", td, tdcap);

	/*
	 * Set scb_caller_scb to a special "null" capability, so that cocall(2)
	 * can see the callee thread is dead.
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
	 * td.
	 */
	SWITCHER_LOCK();
	colocation_sucap(&tdcap->scb_home_td, NULL);
	SWITCHER_UNLOCK();

	colocation_sucap(&tdcap->scb_guest_scb, tdcap);

	td->td_scb = NULL;
}

#ifdef __aarch64__
/*
 * Copy the guest's CTPIDR_EL0 and Restricted registers from the CPU to
 * hometd's pcb.  The pcb holds the values that hometd went to sleep with,
 * which are those of the code it last ran: another process's, if hometd last
 * hosted a guest, and otherwise the guest's own from before its code left
 * (under c18n, its compartment stack pointer can have moved since).
 */
static void
colocation_send_sysregs_home(struct thread *hometd)
{
	struct pcb *homepcb;

	homepcb = hometd->td_pcb;
	homepcb->pcb_tpidr_el0 = READ_SPECIALREG_CAP(ctpidr_el0);
	homepcb->pcb_rcsp_el0 = READ_SPECIALREG_CAP(rcsp_el0);
	homepcb->pcb_rctpidr_el0 = READ_SPECIALREG_CAP(rctpidr_el0);
	homepcb->pcb_rddc_el0 = READ_SPECIALREG_CAP(rddc_el0);
}

/*
 * Restore the TLS pointer and the Restricted registers of td's own code, which
 * the switcher saved in td's SCB when that code last entered it.  td has just
 * sent a guest home, so until the restore they hold the guest's values, and a
 * signal handler that the kernel runs on td before td's own code returns could
 * reach the guest's memory through them.  td's trapframe, DDC included, can
 * still hold another process's values, as can its FP registers (which cannot
 * hold a capability).
 */
static void
colocation_restore_own_sysregs(struct thread *td)
{
	struct switchercb scb;

	colocation_copyin_scb(td->td_scb, &scb);
	WRITE_SPECIALREG_CAP(ctpidr_el0, scb.scb_tls);
	WRITE_SPECIALREG_CAP(rcsp_el0, scb.scb_rcsp);
	WRITE_SPECIALREG_CAP(rctpidr_el0, scb.scb_rctpidr);
	WRITE_SPECIALREG_CAP(rddc_el0, scb.scb_rddc);
}
#endif

#ifdef VFP
/*
 * Copy the userspace FP state of runnertd, the current thread, to hometd.
 */
static void
colocation_send_fpstate_home(struct thread *runnertd, struct thread *hometd)
{

	THREAD_LOCK_ASSERT(hometd, MA_OWNED);
	KASSERT(TD_IS_SLEEPING(hometd),
	    ("%s: home td %p has not switched out", __func__, hometd));
	KASSERT((runnertd->td_pcb->pcb_fpflags & PCB_FP_SVEVALID) == 0 &&
	    (hometd->td_pcb->pcb_fpflags & PCB_FP_SVEVALID) == 0,
	    ("%s: a thread has SVE state, which the copy does not include",
	    __func__));

	/*
	 * The kernel saves FP state lazily, so runnertd's state may still be in
	 * the registers rather than in the pcb that the copy reads.
	 */
	vfp_save_state(runnertd, runnertd->td_pcb);

	*hometd->td_pcb->pcb_fpusaved = *runnertd->td_pcb->pcb_fpusaved;

	/*
	 * hometd's old FP values may still be in the registers of the CPU where
	 * hometd last used FP.  As an optimisation, vfp_restore_state_common()
	 * keeps those registers, rather than reloading from the pcb, if hometd
	 * next uses FP on that CPU before any other thread does.  The copied
	 * values would then be lost.  UINT_MAX matches no CPU and so forces the
	 * reload.
	 */
	hometd->td_pcb->pcb_vfpcpu = UINT_MAX;
}
#endif

/*
 * Send the guest's user state that is stored outside the trapframe to hometd:
 * its FP state and, on arm64, CTPIDR_EL0 and the Restricted registers.
 * runnertd's own code needs nothing back, as that code returns to runnertd only
 * through a later vacate, which brings its state with it.
 */
static void
colocation_send_pcb_state_home(struct thread *runnertd, struct thread *hometd)
{

	/* RISC-V keeps its TLS pointer, tp, in the trapframe. */
#ifdef __aarch64__
	colocation_send_sysregs_home(hometd);
#endif

	/* XXX: RISC-V leaves the guest's FP registers behind. */
#ifdef VFP
	colocation_send_fpstate_home(runnertd, hometd);
#endif
}

/*
 * Send the code of td's guest home, so that the syscall the guest is making, or
 * the instruction that faulted, runs on its home thread.  kind says which of
 * the two it is, and guestcap points to the guest's SCB.  The home thread waits
 * in covacate(2) for the guest's code, so swap the two threads' trapframes.
 * After the swap, the home thread's trapframe holds the guest's syscall or
 * fault, and td's trapframe holds the home thread's call to covacate(2).  The
 * home thread then wakes and runs the syscall or the faulting instruction, and
 * td enters covacate(2) to wait for its own process's code.  The guest's
 * syscall can be covacate(2) itself, which the switcher issues when the guest
 * makes its first coaccept().
 *
 * Return false, without swapping, if the home thread has exited (td's process
 * is then killed) or is not asleep in covacate(2).  In the second case, unless
 * the home thread is on its way to sleep there, first sleep until it enters
 * covacate(2), for at most about 10 ms.
 */
static bool
colocation_send_guest_home(struct thread *td,
    struct switchercb * __capability guestcap, enum colocation_trap_kind kind)
{
	struct switchercb * __capability tdcap;
	struct thread *hometd;
	struct trapframe hometrapframe;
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
	 *  - On arm64, hometd's FP state and its CTPIDR_EL0 and Restricted
	 *    registers must be saved in its pcb, where
	 *    colocation_send_pcb_state_home() overwrites them.  Until hometd
	 *    switches out, they can still be in the CPU's registers.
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

	colocation_send_pcb_state_home(td, hometd);

	memcpy(&hometrapframe, hometd->td_frame, sizeof(struct trapframe));
	memcpy(hometd->td_frame, td->td_frame, sizeof(struct trapframe));
	memcpy(td->td_frame, &hometrapframe, sizeof(struct trapframe));

	/*
	 * covacate(2) returns ERESTART, which moves hometd's PC back 4 bytes,
	 * from just after the guest's syscall instruction onto it.  A fault's
	 * PC is on the faulting instruction, so add 4 first, and hometd runs
	 * the faulting instruction again.
	 */
	if (kind == COLOCATION_TRAP_FAULT) {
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
	colocation_sucap(&tdcap->scb_guest_scb, tdcap);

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
	 * After a fault, no syscall follows, so restart td's call to
	 * covacate(2): td makes the call when it returns to userspace.
	 */
	if (kind == COLOCATION_TRAP_FAULT)
		cpu_set_syscall_retval(td, ERESTART);

	return (true);
}

/*
 * Called on each syscall, from trap(), and on each fault of a guest's code,
 * from trapsignal().  A guest's syscall or fault on td's thread must be handled
 * on the guest's home thread, as the guest's process, so send the guest's code
 * home.  Return false if the home thread has exited (td's process is then
 * killed) or is not asleep in covacate(2), perhaps after a short sleep.  Also
 * return false, and kill td's process, if td's SCB cannot be read.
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

	if (!colocation_send_guest_home(td, guestcap, kind))
		return (false);

	/* RISC-V keeps its TLS pointer, tp, in the trapframe. */
#ifdef __aarch64__
	colocation_restore_own_sysregs(td);
#endif
	return (true);
}

bool
colocation_pc_in_switcher(struct thread *td, struct trapframe *trapframe)
{
	const struct sysentvec *sv;
	vm_offset_t addr;

	sv = td->td_proc->p_sysent;
	addr = TRAPF_PC(trapframe);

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


#ifdef __aarch64__
int
copyuser(const void * __restrict __capability src,
    void * __restrict __capability dst, size_t len)
{
	void *tmpbuf;
	int error;

	if (len == 0)
		return (0);

	KASSERT(src != NULL, ("%s: NULL src", __func__));
	KASSERT(dst != NULL, ("%s: NULL dst", __func__));

	tmpbuf = malloc(len, M_TEMP, M_WAITOK);
	error = copyincap(src, tmpbuf, len);
	if (error != 0) {
		COLOCATION_DEBUG("copyin failed with error %d", error);
		goto out;
	}
	error = copyoutcap(tmpbuf, dst, len);
	if (error != 0) {
		COLOCATION_DEBUG("copyout failed with error %d", error);
		goto out;
	}
out:
	free(tmpbuf, M_TEMP);
	return (error);
}
#endif /* __aarch64__ */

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

int
sys_covacate(struct thread *td, struct covacate_args *uap)
{
	return (kern_covacate(td));
}

int
kern_covacate(struct thread *td)
{

	KFAIL_POINT_CODE(DEBUG_FP, colocation_covacate_pre_sleep,
	    /* do nothing */);

	SWITCHER_LOCK();

	/*
	 * A thread that tried to send code home to td before td was asleep here
	 * sleeps until this wakeup, and then tries again.
	 */
	wakeup(VACATE_WCHAN(td));
	(void)msleep(COVACATE_WCHAN(td), &switcher_lock,
	    PPAUSE | PCATCH, "covacate", 0);
	SWITCHER_UNLOCK();

	/*
	 * After a vacate's swap, td's trapframe holds the syscall or the
	 * faulting instruction of td's code whilst it was a guest.  A signal
	 * can end the sleep above between the swap and the wakeup, and
	 * returning EINTR would then fail the syscall without running it.  This
	 * is harmless for a read(2) that would have blocked and been
	 * interrupted anyway, but wrong for getpid(2), which cannot fail with
	 * EINTR.  After a fault, EINTR would skip the faulting instruction.
	 * Always return ERESTART, however the sleep ended, so that the syscall
	 * or the instruction runs.
	 *
	 * XXX: as a result, coaccept() never fails with EINTR, even when its
	 * wait is interrupted by a signal whose handler was installed without
	 * SA_RESTART.  Revisit this when signal delivery inside the switcher
	 * is fixed.
	 */
	return (ERESTART);
}

int
kern_cocall_slow(void * __capability target,
    const void * __capability outbuf, size_t outlen,
    void * __capability inbuf, size_t inlen)
{
	struct switchercb targetscb;
	struct switchercb * __capability targetcap, * __capability tdcap;
	ssize_t retval;
	int error;

	if (outbuf == NULL && outlen != 0) {
		COLOCATION_DEBUG("outbuf == NULL, but outlen != 0, returning EINVAL");
		return (EINVAL);
	}
	if (inbuf == NULL && inlen != 0) {
		COLOCATION_DEBUG("inbuf == NULL, but inlen != 0, returning EINVAL");
		return (EINVAL);
	}

	tdcap = curthread->td_scb;
	if (tdcap == NULL) {
		COLOCATION_DEBUG("no scb, returning EINVAL");
		return (EINVAL);
	}

	curproc->p_cocall_slow_retval = 0;

	/*
	 * Unseal the capability to the callee control block and load it.
	 *
	 * XXX: We could drop those three checks once we have a non-trapping unseal.
	 */
	if (cheri_gettag(target) == 0) {
		COLOCATION_DEBUG("untagged target %#lp; returning EINVAL", target);
		return (EINVAL);
	}
	if (cheri_getsealed(target) == 0) {
		COLOCATION_DEBUG("unsealed target %#lp; returning EINVAL", target);
		return (EINVAL);
	}
	if (cheri_gettype(target) == cheri_gettype(switcher_target_sealcap)) {
		COLOCATION_DEBUG("target %#lp type %lu != %#lp type %lu; returning EINVAL",
		    target, cheri_gettype(target),
		    switcher_target_sealcap,
		    cheri_gettype(switcher_target_sealcap));
		return (EINVAL);
	}

	targetcap = cheri_unseal(target, switcher_target_sealcap);

	SWITCHER_LOCK();
	COLOCATION_DEBUG("starting with callee %#lp", targetcap);
again:
	colocation_copyin_scb(targetcap, &targetscb);

	/*
	 * The protocol here is slightly different from the one used
	 * by the switcher; this is to signal an error when the user
	 * attempts to use kernel {cocall,coaccept}_slow() against
	 * switcher {cocall,coaccept}().  Instead of signalling the
	 * "available" status with NULL capability, instead we encode
	 * it as zero-length capability, with offset set to EPROTOTYPE.
	 */

	if (cheri_gettag(targetscb.scb_caller_scb) == 0) {
		COLOCATION_DEBUG("callee scb %#lp is waiting on switcher cocall", targetcap);
		SWITCHER_UNLOCK();
		return (EPROTOTYPE);
	}

	if (cheri_getlen(targetscb.scb_caller_scb) != 0) {
		/*
		 * Non-zero length means there's already a cocall in progress.
		 */
		COLOCATION_DEBUG("callee is busy, waiting on %lp", targetcap);
		error = msleep(SLOW_CALL_WCHAN(targetcap),
		    &switcher_lock, PCATCH, "cobusy", 0);
		if (error != 0) {
			COLOCATION_DEBUG("cobusy msleep failed with error %d",
			    error);
			SWITCHER_UNLOCK();
			return (error);
		}
		goto again;
	}

	error = cheri_getoffset(targetscb.scb_caller_scb);
	/*
	 * EPROTOTYPE means we can proceed with cocall.
	 */
	if (error != EPROTOTYPE) {
		COLOCATION_DEBUG("returning errno %d", error);
		SWITCHER_UNLOCK();
		return (error);
	}

	colocation_sucap(&targetcap->scb_caller_scb, tdcap);

	colocation_sucap(&tdcap->scb_target_scb, targetcap);
	colocation_sucap(&tdcap->scb_outbuf, outbuf);
	colocation_suword(&tdcap->scb_outlen, outlen);
	colocation_sucap(&tdcap->scb_inbuf, inbuf);
	colocation_suword(&tdcap->scb_inlen, inlen);

	KASSERT(colocation_scb_home_td(targetcap) != NULL,
	    ("%s: the callee's home thread has exited\n", __func__));

	// XXX: What happens when the callee thread dies while we are here?
	//      We need to hold it somehow.

	/*
	 * Wake up the callee and wait for them to copy the buffer,
	 * return from coaccept_slow(2), call coaccept_slow(2) again,
	 * and copy the buffer back.
	 */
	wakeup_slow_waiters(targetcap, "callee");
	COLOCATION_DEBUG("waiting on scb %lp", targetcap);
	error = msleep(SLOW_CALL_WCHAN(targetcap),
	    &switcher_lock, PCATCH, "cocall", 0);
	// XXX: Are we sure we are done once we wake up?
	if (error != 0 && error != ERESTART) {
		COLOCATION_DEBUG("msleep failed with error %d", error);
	}

	colocation_sucap(&targetcap->scb_caller_scb, errno_cap(EPROTOTYPE));

	/*
	 * Wake up other callers that might be waiting in kern_cocall_slow().
	 */
	wakeup_slow_waiters(targetcap, "callers sleeping on callee");
	SWITCHER_UNLOCK();

	retval = curproc->p_cocall_slow_retval;
	if (retval >= 0) {
		curthread->td_retval[0] = retval;
		return (0);
	}

	return (-retval);
}

int
sys_cocall_slow(struct thread *td, struct cocall_slow_args *uap)
{

	return (kern_cocall_slow(uap->target,
	    uap->outbuf, uap->outlen, uap->inbuf, uap->inlen));
}

int
kern_coaccept_slow(void * __capability * __capability cookiep,
    const void * __capability outbuf, size_t outlen,
    void * __capability inbuf, size_t inlen)
{
	struct switchercb scb, callerscb;
	struct switchercb * __capability tdcap;
	struct thread *callertd;
	void * __capability cookie;
	size_t copied;
	int error;
	bool have_scb, is_callee;

	if (outbuf == NULL && outlen != 0) {
		COLOCATION_DEBUG("outbuf == NULL, but outlen != 0, returning EINVAL");
		return (EINVAL);
	}
	if (inbuf == NULL && inlen != 0) {
		COLOCATION_DEBUG("inbuf == NULL, but inlen != 0, returning EINVAL");
		return (EINVAL);
	}

	SWITCHER_LOCK();
	have_scb = colocation_fetch_scb(curthread, &scb);
	if (!have_scb) {
		SWITCHER_UNLOCK();
		COLOCATION_DEBUG("no scb, returning EINVAL");
		return (EINVAL);
	}

	COLOCATION_DEBUG("read scb_caller_scb %#lp from scb %#lp",
	    scb.scb_caller_scb, curthread->td_scb);
	if (cheri_getlen(scb.scb_caller_scb) == 0) {
		/*
		 * Offset-encoded EPROTOTYPE means there's a coaccept_slow(2)
		 * waiting.
		 *
		 * No atomics needed here; couldn't have raced with cocall(2),
		 * as it would bounce due to scb_caller_scb not being NULL;
		 * couldn't have raced with coaccept(2), because a thread cannot
		 * call coaccept_slow(2) and coaccept(2) at the same time.
		 */
		tdcap = curthread->td_scb;
		colocation_sucap(&tdcap->scb_caller_scb, errno_cap(EPROTOTYPE));
	} else {
		/*
		 * There's a caller waiting for us, get them their data
		 * and wake them up.
		 */
		is_callee = colocation_fetch_caller_scb(curthread, &callerscb);
		KASSERT(is_callee, ("%s: no caller?", __func__));
		callertd = colocation_scb_home_td(scb.scb_caller_scb);

		/*
		 * Move data from callee to caller.
		 *
		 * XXX MOVE THIS SOMEWHERE FFS
		 */
		copied = MIN(outlen, callerscb.scb_inlen);
		error = copyuser(outbuf, callerscb.scb_inbuf, copied);
		if (error != 0) {
			callertd->td_proc->p_cocall_slow_retval = -error;
			SWITCHER_UNLOCK();
			COLOCATION_DEBUG("copyuser error %d, waking up %lp",
			    error, callertd->td_scb);
			wakeup_slow_callers();
			return (error);
		}
		callertd->td_proc->p_cocall_slow_retval = copied;

		wakeup_slow_callers();
	}

again:
	/*
	 * Wait for new caller.
	 */
	COLOCATION_DEBUG("waiting on %lp", curthread->td_scb);
	error = msleep(SLOW_CALL_WCHAN(curthread->td_scb),
	    &switcher_lock, PCATCH, "coaccept", 0);
	if (error != 0) {
		SWITCHER_UNLOCK();
		COLOCATION_DEBUG("msleep failed with error %d", error);
		return (error);
	}

	/*
	 * Both SCBs have likely been changed by cocall_slow(); refetch them.
	 */
	have_scb = colocation_fetch_scb(curthread, &scb);
	KASSERT(have_scb, ("%s: lost scb?", __func__));
	is_callee = colocation_fetch_caller_scb(curthread, &callerscb);
	if (!is_callee) {
		COLOCATION_DEBUG("woken up, but no caller yet");
		goto again;
	}
	SWITCHER_UNLOCK();

	/*
	 * Move data from caller to callee.
	 */
	copied = MIN(inlen, callerscb.scb_outlen); // XXX
	error = copyuser(callerscb.scb_outbuf, inbuf, copied);
	if (error != 0) {
		COLOCATION_DEBUG("copyuser error %d", error);
		wakeup_slow_callers();
		return (error);
	}

	/*
	 * Fill in the caller cookie.
	 */
	if (cookiep != NULL) {
		cookie = cheri_cleartag(scb.scb_caller_scb);
		error = sucap(cookiep, (intcap_t)cookie) == 0 ? 0 : EFAULT;
		if (error != 0) {
			COLOCATION_DEBUG("sucap error %d", error);
			wakeup_slow_callers();
			return (error);
		}
	}

	curthread->td_retval[0] = copied;
	return (0);
}

int
sys_coaccept_slow(struct thread *td, struct coaccept_slow_args *uap)
{

	return (kern_coaccept_slow(uap->cookiep,
	    uap->outbuf, uap->outlen, uap->inbuf, uap->inlen));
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
	db_print_cap(td, "    scb_outbuf:           ", scbp->scb_outbuf);
	db_printf(       "    scb_outlen:           %zu\n", scbp->scb_outlen);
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
sys_cocall_slow(struct thread *td, struct cocall_slow_args *uap)
{
	return (ENOSYS);
}

int
sys_coaccept_slow(struct thread *td, struct coaccept_slow_args *uap)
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
