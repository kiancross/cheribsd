/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2022 SRI International
 * Copyright (c) 2026 Kian Cross
 *
 * This software was developed by SRI International and the University of
 * Cambridge Computer Laboratory (Department of Computer Science and
 * Technology) under Defense Advanced Research Projects Agency (DARPA)
 * Contract No. HR001122C0110 ("ETC").
 *
 * Portions of this software were developed by Kian Cross at the
 * University of Cambridge Computer Laboratory (Department of Computer
 * Science and Technology) under Defense Advanced Research Projects
 * Agency / Air Force Research Laboratory (DARPA/AFRL) Contract
 * No. FA8750-24-C-B047 ("DEC"), with additional support from a grant
 * from Google, Inc., and the Jesus College Embiricos Trust Scholarship.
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

#include <sys/param.h>
#include <sys/cpuset.h>
#include <sys/mman.h>
#include <sys/procdesc.h>
#include <sys/queue.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <fenv.h>
#include <kenv.h>
#include <kvm.h>
#include <libprocstat.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sysexits.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#ifdef CHERIBSD_DYNAMIC_TESTS
#include <cheribsdtest_dynamic.h>
#endif

#include "cheribsdtest.h"

#if defined(__aarch64__)
#include "cheribsdtest_colocation_asm.h"
#endif

static bool
is_colocated_with_parent(void)
{
	struct procstat *psp;
	struct kinfo_proc *kipp;
	struct kinfo_vmentry *kivp;
	pid_t pid, ppid;
	uint pcnt, vmcnt;
	bool found_self, found_parent;

	pid = getpid();
	ppid = getppid();

	psp = procstat_open_sysctl();
	if (psp == NULL)
		err(EX_OSERR, "procstat_open_sysctl");

	kipp = procstat_getprocs(psp, KERN_PROC_PID, getpid(), &pcnt);
	if (kipp == NULL)
		err(EX_OSERR, "procstat_getprocs");
	if (pcnt != 1)
		warnx("got %d processes", pcnt);

	kivp = procstat_getvmmap(psp, kipp, &vmcnt);
	if (kivp == NULL)
		err(EX_OSERR, "procstat_getvmmap");

	found_self = found_parent = false;
	for (u_int i = 0; i < vmcnt; i++) {
		if (kivp[i].kve_pid == pid)
			found_self = true;
		if (kivp[i].kve_pid == ppid)
			found_parent = true;
	}
	if (!found_self)
		errx(EX_SOFTWARE, "Didn't find self in vmstate");

	procstat_freevmmap(psp, kivp);
	procstat_freeprocs(psp, kipp);
	procstat_close(psp);
	return (found_parent);
}

#ifdef CHERIBSD_DYNAMIC_TESTS
static void
coexec_child_cf(void)
{
	if (is_colocated_with_parent())
		exit (0);
	errx(EX_OSERR, "Not colocated with parent");
}

CHERIBSDTEST(colocation_coexec_child,
    "Check that we can coexecve a child and we share a vmspace",
    .ct_child_func = coexec_child_cf)
{
	int pfd, pid;

	pid = pdfork(&pfd, 0);
	if (pid == -1)
		cheribsdtest_failure_err("Fork failed");

	if (pid == 0) {
		cheribsdtest_coexec_child();
	} else {
		int res;

		waitpid(pid, &res, 0);
		if (res == 0) {
			cheribsdtest_success();
		} else if (WIFEXITED(res)) {
			cheribsdtest_failure_errx(
			    "coexecved process exited with %d",
			    WEXITSTATUS(res));
		} else {
			cheribsdtest_failure_errx(
			    "coexecved process failed with status 0x%x", res);
		}
	}
}

static void
allowed_cpus(cpuset_t *mask)
{
	if (cpuset_getaffinity(CPU_LEVEL_WHICH, CPU_WHICH_PID, -1,
	    sizeof(*mask), mask) != 0)
		err(EX_OSERR, "cpuset_getaffinity");
}

/*
 * A race test needs its racing code to run truly in parallel.  On one CPU it
 * never does, and Morello QEMU runs its virtual CPUs one at a time, so in both
 * cases the test could not catch the race.
 */
static const char *
skip_without_parallel_cpus(const struct cheri_test *ctp __unused)
{
	char maker[16];
	cpuset_t mask;

	allowed_cpus(&mask);
	if (CPU_COUNT(&mask) < 2)
		return ("Needs two CPUs");

	if (kenv(KENV_GET, "smbios.system.maker", maker, sizeof(maker)) != -1 &&
	    strcmp(maker, "QEMU") == 0)
		return ("Needs CPUs that run in parallel, which QEMU lacks");

	return (NULL);
}

#define	CONCURRENT_COEXECVE_CHILDREN	3

/*
 * In 20 runs on a 4-CPU Morello board, the test failed after three rounds on
 * average, and after 11 at most.  The test runs at least 14 times the average
 * and twice the maximum, so that it misses the race in fewer than one run in a
 * million.
 */
#define	CONCURRENT_COEXECVE_ROUNDS	50

/*
 * The property is settled inside coexecve(2), before any of the child's code
 * runs, so the child function only exits.
 */
static void
concurrent_coexecve_child(void)
{
	exit(0);
}

/*
 * Each round forks CONCURRENT_COEXECVE_CHILDREN children, which coexecve(2)
 * into this process at the same time, and waits for them all.
 *
 * Property under test: every coexecve succeeds, so every child exits with
 * status 0.
 */
CHERIBSDTEST(colocation_concurrent_coexecve,
    "Check that several processes can coexecve(2) into one vmspace at the "
    "same time",
    .ct_flags = CT_FLAG_SLOW,
    .ct_child_func = concurrent_coexecve_child,
    .ct_check_skip = skip_without_parallel_cpus)
{
	char release_bytes[CONCURRENT_COEXECVE_CHILDREN] = { 0 };
	int release_pipe[2];
	int i, round, status;
	char byte;
	pid_t pid;

	if (pipe(release_pipe) != 0)
		cheribsdtest_failure_err("pipe");

	for (round = 1; round <= CONCURRENT_COEXECVE_ROUNDS; round++) {
		for (i = 0; i < CONCURRENT_COEXECVE_CHILDREN; i++) {
			pid = fork();
			if (pid == -1)
				cheribsdtest_failure_err("fork");

			if (pid == 0) {
				if (read(release_pipe[0], &byte, 1) != 1)
					err(EX_OSERR, "read");

				cheribsdtest_coexec_child();
			}
		}

		/*
		 * One write wakes all the children waiting in read(), so that
		 * their coexecve(2) calls overlap.
		 */
		if (write(release_pipe[1], release_bytes,
		    sizeof(release_bytes)) != sizeof(release_bytes))
			cheribsdtest_failure_err("write");

		for (i = 0; i < CONCURRENT_COEXECVE_CHILDREN; i++) {
			if (wait(&status) == -1)
				cheribsdtest_failure_err("wait");

			CHERIBSDTEST_VERIFY2(WIFEXITED(status) &&
			    WEXITSTATUS(status) == 0,
			    "a child ended with status 0x%x in round %d",
			    status, round);
		}
	}

	cheribsdtest_success();
}

/* cheribsdtest-small-stack is built only for a purecap world's own ABI. */
#if defined(__CHERI_PURE_CAPABILITY__) && !defined(COMPAT_LIBCOMPAT)
#define	COEXECVE_SMALL_STACK_PROGRAM	"/bin/cheribsdtest-small-stack"
#define	COEXECVE_SMALL_STACK_CHILDREN	20

/*
 * The program's PT_GNU_STACK asks for a 1 MiB stack, far smaller than the
 * default 1 GiB.  Each child's stack range stays reserved in the shared
 * vmspace after the child exits, so every later child must skip the ranges
 * of the children before it.
 *
 * Property under test: every coexecve succeeds, so every child exits with
 * status 0.
 */
CHERIBSDTEST(colocation_coexecve_small_stack,
    "Check that repeated coexecve(2)s of a program with a small stack all "
    "succeed")
{
	char *child_argv[] = {
		__DECONST(char *, COEXECVE_SMALL_STACK_PROGRAM), NULL
	};
	int i, status;
	pid_t pid;

	for (i = 1; i <= COEXECVE_SMALL_STACK_CHILDREN; i++) {
		pid = fork();
		if (pid == -1)
			cheribsdtest_failure_err("fork");

		if (pid == 0) {
			coexecve(getppid(), COEXECVE_SMALL_STACK_PROGRAM,
			    child_argv, NULL);

			err(EX_OSERR, "coexecve");
		}

		if (waitpid(pid, &status, 0) == -1)
			cheribsdtest_failure_err("waitpid");

		CHERIBSDTEST_VERIFY2(WIFEXITED(status) &&
		    WEXITSTATUS(status) == 0,
		    "child %d ended with status 0x%x", i, status);
	}

	cheribsdtest_success();
}
#endif

#define	COEXECVE_FAILURES_PROGRAM	"/usr/bin/true"

/*
 * Makes more failing coexecve(2) calls than the kernel has exec argument
 * buffers, and then execs COEXECVE_FAILURES_PROGRAM.  The calls are of two
 * kinds: to a process that has exited (ESRCH), and to the parent with a capv,
 * which coexecvec(2) refuses because the parent's vmspace is not the child's
 * (EPROT).  Each call copies its arguments into a buffer before it looks up
 * the target.  A purecap kernel has 2 * ncpu + 4 buffers and a hybrid one
 * 8 * ncpu, so 8 * ncpu + 1 calls of each kind would use them all up if a
 * failing call kept its buffer.
 */
static void
coexecve_failures_child(void)
{
	char *child_argv[] = {
		__DECONST(char *, COEXECVE_FAILURES_PROGRAM), NULL
	};
	void *capv[] = { NULL };
	long calls, i;
	pid_t exited;

	exited = fork();
	if (exited == -1)
		err(EX_OSERR, "fork");

	if (exited == 0)
		_exit(0);

	if (waitpid(exited, NULL, 0) == -1)
		err(EX_OSERR, "waitpid");

	calls = 8 * sysconf(_SC_NPROCESSORS_CONF) + 1;
	for (i = 0; i < calls; i++) {
		if (coexecve(exited, COEXECVE_FAILURES_PROGRAM, child_argv,
		    NULL) != -1 || errno != ESRCH)
			errx(EX_SOFTWARE, "coexecve to an exited process did "
			    "not fail with ESRCH");
	}

	for (i = 0; i < calls; i++) {
		if (coexecvec(0, COEXECVE_FAILURES_PROGRAM, child_argv, NULL,
		    capv, nitems(capv)) != -1 || errno != EPROT)
			errx(EX_SOFTWARE, "coexecvec with a capv into another "
			    "vmspace did not fail with EPROT");
	}

	execve(COEXECVE_FAILURES_PROGRAM, child_argv, NULL);
	err(EX_OSERR, "execve");
}

/*
 * Once every buffer has leaked, each exec and each coexecve(2) call sleeps in
 * the kernel for ever and cannot be killed.  The calls and the exec therefore
 * run in a child, so that cheribsdtest can still end the test process when
 * the test times out.
 *
 * Property under test: after the failing calls, the child's execve(2)
 * succeeds, so the child exits with status 0.
 */
CHERIBSDTEST(colocation_coexecve_failures_then_exec,
    "Check that coexecve(2) calls that fail before the exec leave execve(2) "
    "working")
{
	pid_t child;
	int status;

	child = fork();
	if (child == -1)
		cheribsdtest_failure_err("fork");

	if (child == 0)
		coexecve_failures_child();

	if (waitpid(child, &status, 0) == -1)
		cheribsdtest_failure_err("waitpid");

	CHERIBSDTEST_VERIFY2(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child ended with status 0x%x", status);
	cheribsdtest_success();
}

/*
 * colocation_coaccept - test runner, forks and
 * coexecs a child, and then waits for the child to register
 * a service. Once it has done so, it cocall's into the service.
 * The child registers a service and calls coaccept, does some
 * validation, and then calls coaccept again to return to the caller.
 * Both send their own pid and validate what they recieve.
 */
static void
coaccept_cf(void)
{
	pid_t caller_pid, parent_pid;
	/*
	 * We use intcapt_t instead of pid_t because the cocall API requires
	 * that their sizes and addresses are 16-byte aligned.
	 */
	intcap_t my_pid;
	intcap_t recvd_pid;
	int error;

	if (!is_colocated_with_parent())
		errx(EX_OSERR, "Not colocated with parent");

	my_pid = getpid();
	parent_pid = getppid();

	error = cosetup(COSETUP_COACCEPT);
	if (error != 0)
		err(EX_OSERR, "cosetup");

	error = coregister(/* ctp->ct_name */ "XXX", NULL);
	if (error != 0)
		err(EX_OSERR, "coregister");

	error = coaccept(NULL, &my_pid, sizeof(my_pid), &recvd_pid, sizeof(recvd_pid));
	if (error < 0)
		err(EX_OSERR, "coaccept");

	if (parent_pid != recvd_pid)
		errx(EX_SOFTWARE, "parent_pid %d != recvd_pid %d", parent_pid,
		    (pid_t) recvd_pid);

	error = cogetcallerpid(&caller_pid);
	if (error != 0)
		cheribsdtest_failure_err("cogetcallerpid");
	if (parent_pid != caller_pid)
		errx(EX_SOFTWARE, "parent_pid %d != caller_pid %d", parent_pid,
		    caller_pid);

	/*
	 * Return from cocall.  Should never return as there won't be
	 * another cocall.
	 */
	error = coaccept(NULL, &my_pid, sizeof(my_pid), &recvd_pid, sizeof(recvd_pid));
	if (error < 0)
		err(EX_OSERR, "coaccept");
	err(EX_SOFTWARE, "Second coaccept returned.");
}

CHERIBSDTEST(colocation_coaccept,
    "Configure the child to coaccept and handle one cocall",
    .ct_child_func = coaccept_cf)
{
	pid_t fork_pid;
	/*
	 * We use intcapt_t instead of pid_t because the cocall API requires
	 * that their sizes and addresses are 16-byte aligned.
	 */
	intcap_t my_pid;
	intcap_t recvd_pid;
	int pfd;

	if (is_colocated_with_parent())
		cheribsdtest_failure_errx(
		    "test runner colocated with main " PROG "process");

	my_pid = getpid();

	fork_pid = pdfork(&pfd, 0);
	if (fork_pid == -1)
		cheribsdtest_failure_err("Fork failed");

	if (fork_pid == 0) {
		cheribsdtest_coexec_child();
	} else {
		void *target;
		int error;
		int res;

		error = cosetup(COSETUP_COCALL);
		if (error != 0)
			err(EX_OSERR, "cosetup");

		while ((error = colookup(/* ctp->ct_name */ "XXX", &target)) != 0 &&
		    errno == ESRCH && waitpid(fork_pid, &res, WNOHANG) == 0)
			usleep(1000);
		if (error != 0)
			cheribsdtest_failure_err("colookup");

		error = cocall(target, &my_pid, sizeof(my_pid), &recvd_pid,
		    sizeof(recvd_pid));
		if (error < 0)
			cheribsdtest_failure_err("cocall");

		if (recvd_pid != fork_pid) {
			cheribsdtest_failure_errx("recvd_pid %d != fork_pid %d",
			    (pid_t) recvd_pid, fork_pid);
		}

		/*
		 * The child process is now back in coaccept so signal
		 * the process to exit and wait for it.
		 */
		pdkill(pfd, SIGHUP);
		waitpid(fork_pid, &res, 0);
		if (WIFSIGNALED(res) && WTERMSIG(res) == SIGHUP) {
			cheribsdtest_success();
		} else if (WIFEXITED(res)) {
			cheribsdtest_failure_errx(
			    "coexecved process exited with %d",
			    WEXITSTATUS(res));
		} else {
			cheribsdtest_failure_errx(
			    "coexecved process failed with status 0x%x", res);
		}
	}
}

static pid_t colocation_callee;

static void
kill_colocation_callee(void)
{
	(void)kill(colocation_callee, SIGKILL);
	(void)waitpid(colocation_callee, NULL, 0);
}

static void *
wait_for_service(const char *service, pid_t callee)
{
	void *target;
	int error;

	CHERIBSDTEST_VERIFY2(colocation_callee == 0,
	    "wait_for_service() called twice");

	colocation_callee = callee;

	/*
	 * cheribsdtest_success() and the failure functions all call exit(),
	 * so the callee is killed whether the test passes or fails.
	 */
	if (atexit(kill_colocation_callee) != 0)
		cheribsdtest_failure_err("atexit");

	if (cosetup(COSETUP_COCALL) != 0)
		cheribsdtest_failure_err("cosetup");

	/*
	 * Poll until the callee registers the service.  The waitpid() call
	 * ends the wait if the callee exits before registering.
	 */
	while ((error = colookup(service, &target)) != 0 &&
	    errno == ESRCH && waitpid(callee, NULL, WNOHANG) == 0)
		usleep(1000);

	if (error != 0)
		cheribsdtest_failure_err("colookup");

	return (target);
}

/* Fail the test unless the cocall succeeds and the reply fills recv_buf. */
static void
cocall_or_fail(void *target, void *send_buf, size_t send_size,
    void *recv_buf, size_t recv_size)
{
	ssize_t received;

	received = cocall(target, send_buf, send_size, recv_buf, recv_size);
	if (received < 0)
		cheribsdtest_failure_err("cocall");

	if ((size_t)received != recv_size)
		cheribsdtest_failure_errx("reply is %zd bytes, want %zu",
		    received, recv_size);
}

#define	COLOCATION_CAPTOFD_SAME_FILE_SERVICE	"colocation_captofd_same_file"

struct captofd_same_file_message {
	void	*cap;
	int	error;
};

static void __dead2
captofd_same_file_callee(void)
{
	struct captofd_same_file_message msg;
	int fd;

	if (cosetup(COSETUP_COACCEPT) != 0)
		err(EX_OSERR, "cosetup");

	if (coregister(COLOCATION_CAPTOFD_SAME_FILE_SERVICE, NULL) != 0)
		err(EX_OSERR, "coregister");

	if (coaccept(NULL, NULL, 0, &msg, sizeof(msg)) < 0)
		err(EX_OSERR, "coaccept");

	msg.error = 0;
	if (captofd(msg.cap, &fd) != 0)
		msg.error = errno;
	else if (write(fd, "x", 1) != 1)
		msg.error = errno;

	if (coaccept(NULL, &msg, sizeof(msg), &msg, sizeof(msg)) < 0)
		err(EX_OSERR, "coaccept");

	errx(EX_SOFTWARE, "second coaccept returned");
}

CHERIBSDTEST(colocation_captofd_same_file,
    "Check that captofd(2) in a callee returns a descriptor for the file its "
    "caller passed to capfromfd(2)",
    .ct_child_func = captofd_same_file_callee)
{
	struct captofd_same_file_message msg;
	void *target;
	pid_t pid;
	int fds[2];
	char c;

	pid = fork();
	if (pid == -1)
		cheribsdtest_failure_err("fork");

	if (pid == 0)
		cheribsdtest_coexec_child();

	target = wait_for_service(COLOCATION_CAPTOFD_SAME_FILE_SERVICE, pid);

	/*
	 * Create the pipe after the fork, so that the callee can reach it only
	 * through the passed descriptor.
	 */
	if (pipe2(fds, O_NONBLOCK) != 0)
		cheribsdtest_failure_err("pipe2");

	if (capfromfd(&msg.cap, fds[1]) != 0)
		cheribsdtest_failure_err("capfromfd");

	cocall_or_fail(target, &msg, sizeof(msg), &msg, sizeof(msg));
	if (msg.error != 0)
		cheribsdtest_failure_errx("the callee's captofd(2) or write(2) "
		    "failed with errno %d", msg.error);

	if (read(fds[0], &c, 1) != 1)
		cheribsdtest_failure_err("read of the callee's byte");

	cheribsdtest_success();
}

static void
burn_cpu(unsigned long iterations)
{
	unsigned long x = 1;

	for (unsigned long i = 0; i < iterations; i++) {
		x = x * 1664525 + 1013904223;

		/* Stop the compiler from removing the loop. */
		asm volatile("" : "+r"(x));
	}
}

static double
user_cpu_time_of(pid_t pid)
{
	struct procstat *ps;
	struct kinfo_proc *kp;
	struct rusage *ru;
	unsigned int count;
	double cpu;

	ps = procstat_open_sysctl();
	if (ps == NULL)
		return (-1);

	kp = procstat_getprocs(ps, KERN_PROC_PID, pid, &count);
	if (kp == NULL || count == 0) {
		procstat_close(ps);
		return (-1);
	}

	ru = &kp[0].ki_rusage;
	cpu = ru->ru_utime.tv_sec + ru->ru_utime.tv_usec * 1e-6;

	procstat_freeprocs(ps, kp);
	procstat_close(ps);

	return (cpu);
}

#define	COLOCATION_CALLEE_CPU_TIME_SERVICE	"colocation_callee_cpu_time"

/*
 * Several statclock ticks of user CPU time.  The kernel splits run time
 * into user and system time by counting ticks, so a burn shorter than a
 * tick can show no user time even when the kernel charges it to the
 * callee.  The ticks beyond the first are a safety margin.
 */
#define	COLOCATION_CALLEE_CPU_TIME_BURN_ITERATIONS	20000000UL

static void
colocation_callee_cpu_time_callee(void)
{
	intcap_t buf = 0;
	ssize_t received;

	if (cosetup(COSETUP_COACCEPT) != 0)
		err(EX_OSERR, "cosetup");

	if (coregister(COLOCATION_CALLEE_CPU_TIME_SERVICE, NULL) != 0)
		err(EX_OSERR, "coregister");

	received = coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf));
	if (received < 0)
		err(EX_OSERR, "coaccept");

	burn_cpu(COLOCATION_CALLEE_CPU_TIME_BURN_ITERATIONS);

	received = coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf));
	if (received < 0)
		err(EX_OSERR, "coaccept");

	errx(EX_SOFTWARE, "second coaccept returned");
}

CHERIBSDTEST(colocation_callee_cpu_time,
    "Check that user CPU time a callee uses during a cocall is charged to the "
    "callee, not the caller",
    .ct_flags = CT_FLAG_SLOW,
    .ct_child_func = colocation_callee_cpu_time_callee,
    .ct_xfail_reason =
	"The kernel charges CPU time to the process that owns the thread, "
	"even while another process's code runs on it")
{
	void *target;
	double caller_start, callee_start, caller_end, callee_end;
	double caller_delta, callee_delta;
	intcap_t buf = 0;
	pid_t pid, my_pid;

	pid = fork();
	if (pid == -1)
		cheribsdtest_failure_err("Fork failed");

	if (pid == 0) {
		cheribsdtest_coexec_child();
	} else {
		my_pid = getpid();

		target = wait_for_service(COLOCATION_CALLEE_CPU_TIME_SERVICE,
		    pid);

		caller_start = user_cpu_time_of(my_pid);
		callee_start = user_cpu_time_of(pid);

		cocall_or_fail(target, &buf, sizeof(buf), &buf, sizeof(buf));

		caller_end = user_cpu_time_of(my_pid);
		callee_end = user_cpu_time_of(pid);

		caller_delta = caller_end - caller_start;
		callee_delta = callee_end - callee_start;

		/*
		 * The 1 ms floor stops a pass when neither delta is large
		 * enough to measure.  Once the kernel charges the burn to
		 * the callee, the caller gains only the user time of its
		 * user_cpu_time_of() calls, well under 1% of the burn.  So
		 * the 100x ratio fails only a fix that still charges the
		 * caller over 1% of the burn.
		 */
		if (callee_delta > 0.001 && callee_delta > caller_delta * 100) {
			cheribsdtest_success();
		} else {
			cheribsdtest_failure_errx(
			    "user CPU time charged to the wrong process: "
			    "caller=%.6fs callee=%.6fs",
			    caller_delta, callee_delta);
		}
	}
}

#define	COLOCATION_COPY_LENGTH_SERVICE	"colocation_copy_length"

/*
 * The largest length that cocall() and coaccept() accept (must be a multiple
 * of the capability size).  It is far larger than the test's 16-byte input
 * length, so code that compares the two is likely to fail if it confuses
 * signed and unsigned values or lets their difference wrap around.
 */
#define	COPY_LENGTH_MAX	(SIZE_MAX & ~(sizeof(void * __capability) - 1))

static void __dead2
copy_length_callee(void)
{
	intcap_t buf = 0;
	ssize_t received;

	if (cosetup(COSETUP_COACCEPT) != 0)
		err(EX_OSERR, "cosetup");

	if (coregister(COLOCATION_COPY_LENGTH_SERVICE, NULL) != 0)
		err(EX_OSERR, "coregister");

	received = coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf));
	if (received < 0)
		err(EX_OSERR, "coaccept");

	/* The reply carries the number of bytes that the cocall copied in. */
	buf = received;

	/*
	 * The output length is far more than buf holds, so the copy must use
	 * the caller's input length.
	 */
	if (coaccept(NULL, &buf, COPY_LENGTH_MAX, &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	errx(EX_SOFTWARE, "second coaccept returned");
}

CHERIBSDTEST(colocation_copy_length,
    "Check that a cocall and its reply each use the input length when it "
    "is far smaller than the output length",
    .ct_child_func = copy_length_callee)
{
	void *target;
	intcap_t buf = 0;
	pid_t pid;

	pid = fork();
	if (pid == -1)
		cheribsdtest_failure_err("fork");

	if (pid == 0)
		cheribsdtest_coexec_child();

	target = wait_for_service(COLOCATION_COPY_LENGTH_SERVICE, pid);

	/*
	 * The output length is far more than buf holds, so the copy must use
	 * the callee's input length.
	 */
	cocall_or_fail(target, &buf, COPY_LENGTH_MAX, &buf, sizeof(buf));

	if (buf != sizeof(buf))
		cheribsdtest_failure_errx("callee received %zd bytes, want %zu",
		    (ssize_t)buf, sizeof(buf));

	cheribsdtest_success();
}

#define	COLOCATION_ZERO_LENGTH_SERVICE	"colocation_zero_length"
#define	ZERO_LENGTH_CALLER_MARKER	0x5ca11e12
#define	ZERO_LENGTH_CALLEE_MARKER	0x5ca11ee0

static void __dead2
zero_length_callee(void)
{
	intcap_t buf = ZERO_LENGTH_CALLEE_MARKER;
	ssize_t received;

	if (cosetup(COSETUP_COACCEPT) != 0)
		err(EX_OSERR, "cosetup");

	if (coregister(COLOCATION_ZERO_LENGTH_SERVICE, NULL) != 0)
		err(EX_OSERR, "coregister");

	received = coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf));
	if (received < 0)
		err(EX_OSERR, "coaccept");

	/*
	 * The reply carries the number of bytes that the cocall copied in, or
	 * the value that a wrong copy left in buf.
	 */
	if (buf == ZERO_LENGTH_CALLEE_MARKER)
		buf = received;

	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	/*
	 * The caller's input length is zero, so this reply copies nothing.  buf
	 * holds a marker different from the caller's, so a wrong copy would
	 * show.
	 */
	buf = ZERO_LENGTH_CALLEE_MARKER;
	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	errx(EX_SOFTWARE, "third coaccept returned");
}

CHERIBSDTEST(colocation_zero_length,
    "Check that a zero-length cocall or reply is valid and copies nothing",
    .ct_child_func = zero_length_callee)
{
	void *target;
	intcap_t buf;
	pid_t pid;

	pid = fork();
	if (pid == -1)
		cheribsdtest_failure_err("fork");

	if (pid == 0)
		cheribsdtest_coexec_child();

	target = wait_for_service(COLOCATION_ZERO_LENGTH_SERVICE, pid);

	buf = ZERO_LENGTH_CALLER_MARKER;
	cocall_or_fail(target, &buf, 0, &buf, sizeof(buf));
	if (buf != 0)
		cheribsdtest_failure_errx("callee received %zd bytes, want 0",
		    (ssize_t)buf);

	buf = ZERO_LENGTH_CALLER_MARKER;
	cocall_or_fail(target, &buf, sizeof(buf), &buf, 0);
	if (buf != ZERO_LENGTH_CALLER_MARKER)
		cheribsdtest_failure_errx("a zero-length reply changed buf");

	cheribsdtest_success();
}

/*
 * Return a page that cannot be read.  mmap() with PROT_NONE would return a
 * capability with no read permission, so a copy from it would fail with EPROT
 * instead of a page fault's EFAULT.
 */
static char *
inaccessible_page(void)
{
	char *page;

	page = mmap(NULL, getpagesize(), PROT_READ | PROT_WRITE, MAP_ANON,
	    -1, 0);

	if (page == MAP_FAILED)
		err(EX_OSERR, "mmap");

	if (mprotect(page, getpagesize(), PROT_NONE) != 0)
		err(EX_OSERR, "mprotect");

	return (page);
}

#define	COLOCATION_COPY_FAULT_SERVICE	"colocation_copy_fault"

static void __dead2
copy_fault_callee(void)
{
	intcap_t buf = 0;

	if (cosetup(COSETUP_COACCEPT) != 0)
		err(EX_OSERR, "cosetup");

	if (coregister(COLOCATION_COPY_FAULT_SERVICE, NULL) != 0)
		err(EX_OSERR, "coregister");

	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	/* Reply to the good cocall, the only one that reaches the callee. */
	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	errx(EX_SOFTWARE, "second coaccept returned");
}

static void
copy_fault_cocall(void *target, void *bad, const char *what, int want)
{
	intcap_t buf = 0;

	if (cocall(target, bad, sizeof(buf), &buf, sizeof(buf)) != -1)
		cheribsdtest_failure_errx("cocall from %s buffer succeeded",
		    what);

	if (errno != want)
		cheribsdtest_failure_errx("cocall from %s buffer failed with "
		    "errno %d, want %d", what, errno, want);
}

CHERIBSDTEST(colocation_cocall_copy_fault,
    "Check that a cocall with an output buffer that the caller cannot read "
    "fails with EFAULT or EPROT and leaves the callee usable",
    .ct_child_func = copy_fault_callee)
{
	void *target;
	intcap_t buf = 0;
	pid_t pid;

	pid = fork();
	if (pid == -1)
		cheribsdtest_failure_err("fork");

	if (pid == 0)
		cheribsdtest_coexec_child();

	target = wait_for_service(COLOCATION_COPY_FAULT_SERVICE, pid);

	copy_fault_cocall(target, inaccessible_page(), "an inaccessible",
	    EFAULT);
	copy_fault_cocall(target, cheri_cleartag(&buf), "an untagged", EPROT);

	/*
	 * Check that the failed cocalls above released the callee's lock:
	 * otherwise this cocall never returns.
	 */
	cocall_or_fail(target, &buf, sizeof(buf), &buf, sizeof(buf));

	cheribsdtest_success();
}

#define	FAILED_RECEIVE_CALLER_MARKER	0x5ca11e13
#define	FAILED_RECEIVE_STALE_REPLY	0x57a1e

/*
 * Retry a coaccept() that failed, with the errno in error, when a cocall
 * reached it, as a server that retries after any error does.  For the retry,
 * the output buffer holds FAILED_RECEIVE_STALE_REPLY, which stands for the
 * reply to an earlier caller.  After it, reply to the next cocall with error.
 */
static void __dead2
retry_coaccept_with_stale_reply(int error)
{
	intcap_t buf = FAILED_RECEIVE_STALE_REPLY;

	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	buf = error;
	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	errx(EX_SOFTWARE, "coaccept returned");
}

/*
 * Check that a cocall through target, whose callee runs
 * retry_coaccept_with_stale_reply() after a failed coaccept(), fails with
 * ECONNRESET without receiving the stale reply, and that the next cocall
 * receives want as the failed coaccept()'s errno.
 */
static void
check_failed_receive(void *target, int want)
{
	intcap_t buf = FAILED_RECEIVE_CALLER_MARKER;

	if (cocall(target, &buf, sizeof(buf), &buf, sizeof(buf)) != -1)
		cheribsdtest_failure_errx("cocall succeeded");

	if (errno != ECONNRESET)
		cheribsdtest_failure_errx("cocall failed with errno %d, "
		    "expected ECONNRESET", errno);

	if (buf != FAILED_RECEIVE_CALLER_MARKER)
		cheribsdtest_failure_errx("failed cocall received %#jx",
		    (uintmax_t)buf);

	cocall_or_fail(target, &buf, sizeof(buf), &buf, sizeof(buf));
	if (buf != want)
		cheribsdtest_failure_errx("callee's coaccept gave errno %jd, "
		    "expected %d", (intmax_t)buf, want);
}

#define	COLOCATION_UNWRITABLE_COOKIE_SERVICE	"colocation_unwritable_cookie"

static void __dead2
unwritable_cookie_callee(void)
{
	void *cookie;
	intcap_t buf = 0;
	int error;

	if (cosetup(COSETUP_COACCEPT) != 0)
		err(EX_OSERR, "cosetup");

	if (coregister(COLOCATION_UNWRITABLE_COOKIE_SERVICE, NULL) != 0)
		err(EX_OSERR, "coregister");

	error = 0;
	if (coaccept(cheri_cleartag(&cookie), &buf, sizeof(buf), &buf,
	    sizeof(buf)) < 0)
		error = errno;

	retry_coaccept_with_stale_reply(error);
}

CHERIBSDTEST(colocation_coaccept_unwritable_cookie,
    "Check that a coaccept with an untagged cookie pointer fails with EPROT "
    "when a cocall reaches it, and that the cocall fails with ECONNRESET "
    "instead of receiving the callee's next reply",
    .ct_child_func = unwritable_cookie_callee)
{
	void *target;
	pid_t pid;

	pid = fork();
	if (pid == -1)
		cheribsdtest_failure_err("fork");

	if (pid == 0)
		cheribsdtest_coexec_child();

	target = wait_for_service(COLOCATION_UNWRITABLE_COOKIE_SERVICE, pid);
	check_failed_receive(target, EPROT);

	cheribsdtest_success();
}

#define	COLOCATION_COACCEPT_UNWRITABLE_INPUT_BUFFER_SERVICE \
	"colocation_coaccept_unwritable_input_buffer"

static void __dead2
coaccept_unwritable_input_buffer_callee(void)
{
	intcap_t buf = 0;
	int error;

	if (cosetup(COSETUP_COACCEPT) != 0)
		err(EX_OSERR, "cosetup");

	if (coregister(COLOCATION_COACCEPT_UNWRITABLE_INPUT_BUFFER_SERVICE,
	    NULL) != 0)
		err(EX_OSERR, "coregister");

	error = 0;
	if (coaccept(NULL, &buf, sizeof(buf), cheri_cleartag(&buf),
	    sizeof(buf)) < 0)
		error = errno;

	retry_coaccept_with_stale_reply(error);
}

CHERIBSDTEST(colocation_coaccept_unwritable_input_buffer,
    "Check that a coaccept with an untagged input buffer fails with EPROT "
    "when a cocall reaches it, and that the cocall fails with ECONNRESET "
    "instead of receiving the callee's next reply",
    .ct_child_func = coaccept_unwritable_input_buffer_callee)
{
	void *target;
	pid_t pid;

	pid = fork();
	if (pid == -1)
		cheribsdtest_failure_err("fork");

	if (pid == 0)
		cheribsdtest_coexec_child();

	target = wait_for_service(
	    COLOCATION_COACCEPT_UNWRITABLE_INPUT_BUFFER_SERVICE, pid);
	check_failed_receive(target, EPROT);

	cheribsdtest_success();
}

#define	COLOCATION_BAD_OUTPUT_BUFFER_SERVICE	"colocation_bad_output_buffer"

/*
 * Try to reply from bad, and then reply with the errno of that attempt.
 */
static void
bad_output_buffer_reply(const void *bad)
{
	intcap_t buf = 0;
	int error;

	error = 0;
	if (coaccept(NULL, bad, sizeof(buf), &buf, sizeof(buf)) < 0)
		error = errno;

	buf = error;
	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");
}

static void __dead2
bad_output_buffer_callee(void)
{
	intcap_t buf = 0;
	char *page;

	/*
	 * Make the page before the first coaccept(): a syscall after it would
	 * send this code home before the bad reply.
	 */
	page = inaccessible_page();

	if (cosetup(COSETUP_COACCEPT) != 0)
		err(EX_OSERR, "cosetup");

	if (coregister(COLOCATION_BAD_OUTPUT_BUFFER_SERVICE, NULL) != 0)
		err(EX_OSERR, "coregister");

	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	bad_output_buffer_reply(page);
	bad_output_buffer_reply(cheri_cleartag(&buf));

	errx(EX_SOFTWARE, "coaccept returned");
}

/*
 * The callee's coaccept() from a bad output buffer fails and leaves this
 * cocall waiting.  The callee then replies with that coaccept()'s errno, so a
 * reply equal to want shows that this cocall waited.
 */
static void
bad_output_buffer_cocall(void *target, const char *what, int want)
{
	intcap_t buf = 0;

	cocall_or_fail(target, &buf, sizeof(buf), &buf, sizeof(buf));

	if (buf != want)
		cheribsdtest_failure_errx("callee's coaccept from %s output "
		    "buffer gave errno %jd, expected %d", what, (intmax_t)buf,
		    want);
}

CHERIBSDTEST(colocation_coaccept_bad_output_buffer,
    "Check that a coaccept with an unreadable output buffer fails with "
    "EFAULT or EPROT, and that the caller keeps waiting for a reply",
    .ct_child_func = bad_output_buffer_callee)
{
	void *target;
	pid_t pid;

	pid = fork();
	if (pid == -1)
		cheribsdtest_failure_err("fork");

	if (pid == 0)
		cheribsdtest_coexec_child();

	target = wait_for_service(COLOCATION_BAD_OUTPUT_BUFFER_SERVICE, pid);

	bad_output_buffer_cocall(target, "an inaccessible", EFAULT);
	bad_output_buffer_cocall(target, "an untagged", EPROT);

	cheribsdtest_success();
}

#define	COLOCATION_COCALL_UNWRITABLE_INPUT_BUFFER_SERVICE \
	"colocation_cocall_unwritable_input_buffer"

static void __dead2
cocall_unwritable_input_buffer_callee(void)
{
	intcap_t buf = 0;

	if (cosetup(COSETUP_COACCEPT) != 0)
		err(EX_OSERR, "cosetup");

	if (coregister(COLOCATION_COCALL_UNWRITABLE_INPUT_BUFFER_SERVICE,
	    NULL) != 0)
		err(EX_OSERR, "coregister");

	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	/*
	 * The first cocall's input buffer is untagged, so this reply fails the
	 * first cocall, and this coaccept() returns with the second cocall.
	 */
	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	errx(EX_SOFTWARE, "coaccept returned");
}

CHERIBSDTEST(colocation_cocall_unwritable_input_buffer,
    "Check that a cocall with an untagged input buffer fails with EPROT "
    "when the reply reaches it, and that the callee then receives the "
    "next cocall",
    .ct_child_func = cocall_unwritable_input_buffer_callee)
{
	void *target;
	intcap_t buf = 0;
	pid_t pid;

	pid = fork();
	if (pid == -1)
		cheribsdtest_failure_err("fork");

	if (pid == 0)
		cheribsdtest_coexec_child();

	target = wait_for_service(
	    COLOCATION_COCALL_UNWRITABLE_INPUT_BUFFER_SERVICE, pid);

	if (cocall(target, &buf, sizeof(buf), cheri_cleartag(&buf),
	    sizeof(buf)) != -1)
		cheribsdtest_failure_errx(
		    "cocall with an untagged input buffer succeeded");

	if (errno != EPROT)
		cheribsdtest_failure_errx("cocall with an untagged input "
		    "buffer failed with errno %d, expected EPROT", errno);

	/*
	 * Check that the reply released the callee's lock and left the
	 * callee waiting for its next call: otherwise this cocall fails or
	 * never returns.
	 */
	cocall_or_fail(target, &buf, sizeof(buf), &buf, sizeof(buf));

	cheribsdtest_success();
}

CHERIBSDTEST(colocation_colookup_unregistered,
    "Check that colookup(2) of a name that no process has registered fails "
    "with ESRCH")
{
	void *target;

	CHERIBSDTEST_CHECK_CALL_ERROR(
	    colookup("colocation_colookup_unregistered", &target), ESRCH);

	cheribsdtest_success();
}

static void
bad_target_cocall(void *target, const char *what)
{
	intcap_t buf = 0;

	if (cocall(target, &buf, sizeof(buf), &buf, sizeof(buf)) != -1)
		cheribsdtest_failure_errx("cocall to %s target succeeded",
		    what);

	if (errno != EINVAL)
		cheribsdtest_failure_errx("cocall to %s target failed with "
		    "errno %d, want EINVAL", what, errno);
}

CHERIBSDTEST(colocation_cocall_bad_target,
    "Check that a cocall to an invalid target fails with EINVAL")
{
	intcap_t buf = 0;

	if (cosetup(COSETUP_COCALL) != 0)
		cheribsdtest_failure_err("cosetup");

	bad_target_cocall(&buf, "an unsealed");
	bad_target_cocall(cheri_seal(&buf, get_sealcap()), "a wrongly sealed");
	bad_target_cocall(NULL, "a NULL");

	cheribsdtest_success();
}

#define	COLOCATION_BAD_LENGTH_SERVICE	"colocation_bad_length"
#define	BAD_LENGTH	8

static void
bad_length_coaccept(size_t outlen, size_t inlen)
{
	intcap_t buf = 0;

	if (coaccept(NULL, &buf, outlen, &buf, inlen) != -1)
		errx(EX_SOFTWARE, "coaccept with output length %zu and "
		    "input length %zu succeeded", outlen, inlen);

	if (errno != EINVAL)
		errx(EX_SOFTWARE, "coaccept with output length %zu and "
		    "input length %zu failed with errno %d, want EINVAL",
		    outlen, inlen, errno);
}

static void __dead2
bad_length_callee(void)
{
	intcap_t buf = 0;

	if (cosetup(COSETUP_COACCEPT) != 0)
		err(EX_OSERR, "cosetup");

	bad_length_coaccept(BAD_LENGTH, sizeof(buf));
	bad_length_coaccept(sizeof(buf), BAD_LENGTH);

	if (coregister(COLOCATION_BAD_LENGTH_SERVICE, NULL) != 0)
		err(EX_OSERR, "coregister");

	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	/* Only the good cocall reaches the callee, so reply to it. */
	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	errx(EX_SOFTWARE, "second coaccept returned");
}

static void
bad_length_cocall(void *target, size_t outlen, size_t inlen)
{
	intcap_t buf = 0;

	if (cocall(target, &buf, outlen, &buf, inlen) != -1)
		cheribsdtest_failure_errx("cocall with output length %zu and "
		    "input length %zu succeeded", outlen, inlen);

	if (errno != EINVAL)
		cheribsdtest_failure_errx("cocall with output length %zu and "
		    "input length %zu failed with errno %d, want EINVAL",
		    outlen, inlen, errno);
}

CHERIBSDTEST(colocation_bad_length,
    "Check that a cocall or coaccept with a length that is not a multiple "
    "of 16 fails with EINVAL",
    .ct_child_func = bad_length_callee)
{
	void *target;
	intcap_t buf = 0;
	pid_t pid;

	pid = fork();
	if (pid == -1)
		cheribsdtest_failure_err("fork");

	if (pid == 0)
		cheribsdtest_coexec_child();

	/*
	 * If the callee's own coaccept() checks fail, it exits without
	 * registering, and wait_for_service() fails.
	 */
	target = wait_for_service(COLOCATION_BAD_LENGTH_SERVICE, pid);

	bad_length_cocall(target, BAD_LENGTH, sizeof(buf));
	bad_length_cocall(target, sizeof(buf), BAD_LENGTH);

	cocall_or_fail(target, &buf, sizeof(buf), &buf, sizeof(buf));

	cheribsdtest_success();
}

/* Aligned for a 64-bit integer, but not for a capability. */
#define	MISALIGNED_POINTER_OFFSET	8

#define	COLOCATION_MISALIGNED_BUFFER_SERVICE	"colocation_misaligned_buffer"

static void
misaligned_buffer_coaccept(const void *outbuf, void *inbuf, const char *what)
{
	if (coaccept(NULL, outbuf, sizeof(intcap_t), inbuf,
	    sizeof(intcap_t)) != -1)
		errx(EX_SOFTWARE, "coaccept with a misaligned %s succeeded",
		    what);

	if (errno != EINVAL)
		errx(EX_SOFTWARE, "coaccept with a misaligned %s failed with "
		    "errno %d, expected EINVAL", what, errno);
}

static void __dead2
misaligned_buffer_callee(void)
{
	intcap_t buf[2] = { 0 };
	void *misaligned = (char *)buf + MISALIGNED_POINTER_OFFSET;

	if (cosetup(COSETUP_COACCEPT) != 0)
		err(EX_OSERR, "cosetup");

	misaligned_buffer_coaccept(misaligned, buf, "output buffer");
	misaligned_buffer_coaccept(buf, misaligned, "input buffer");

	if (coregister(COLOCATION_MISALIGNED_BUFFER_SERVICE, NULL) != 0)
		err(EX_OSERR, "coregister");

	if (coaccept(NULL, buf, sizeof(intcap_t), buf, sizeof(intcap_t)) < 0)
		err(EX_OSERR, "coaccept");

	/* Only the good cocall reaches the callee, so reply to it. */
	if (coaccept(NULL, buf, sizeof(intcap_t), buf, sizeof(intcap_t)) < 0)
		err(EX_OSERR, "coaccept");

	errx(EX_SOFTWARE, "second coaccept returned");
}

static void
misaligned_buffer_cocall(void *target, const void *outbuf, void *inbuf,
    const char *what)
{
	if (cocall(target, outbuf, sizeof(intcap_t), inbuf,
	    sizeof(intcap_t)) != -1)
		cheribsdtest_failure_errx("cocall with a misaligned %s "
		    "succeeded", what);

	if (errno != EINVAL)
		cheribsdtest_failure_errx("cocall with a misaligned %s failed "
		    "with errno %d, expected EINVAL", what, errno);
}

CHERIBSDTEST(colocation_misaligned_buffer,
    "Check that a cocall or coaccept with a buffer that is not 16-byte "
    "aligned fails with EINVAL",
    .ct_child_func = misaligned_buffer_callee)
{
	void *target;
	intcap_t buf[2] = { 0 };
	void *misaligned = (char *)buf + MISALIGNED_POINTER_OFFSET;
	pid_t pid;

	pid = fork();
	if (pid == -1)
		cheribsdtest_failure_err("fork");

	if (pid == 0)
		cheribsdtest_coexec_child();

	/*
	 * If the callee's own coaccept() checks fail, it exits without
	 * registering, and wait_for_service() fails.
	 */
	target = wait_for_service(COLOCATION_MISALIGNED_BUFFER_SERVICE, pid);

	misaligned_buffer_cocall(target, misaligned, buf, "output buffer");
	misaligned_buffer_cocall(target, buf, misaligned, "input buffer");

	cocall_or_fail(target, buf, sizeof(intcap_t), buf, sizeof(intcap_t));

	cheribsdtest_success();
}

#define	COLOCATION_MISALIGNED_COOKIE_SERVICE	"colocation_misaligned_cookie"

static void __dead2
misaligned_cookie_callee(void)
{
	void *cookie[2];
	void *misaligned = (char *)cookie + MISALIGNED_POINTER_OFFSET;
	intcap_t buf = 0;
	int error;

	if (cosetup(COSETUP_COACCEPT) != 0)
		err(EX_OSERR, "cosetup");

	/*
	 * Register first, because a coaccept() that accepts the misaligned
	 * cookie pointer waits for a cocall.  Without the service, the caller
	 * could not make that cocall, and the test would time out.
	 */
	if (coregister(COLOCATION_MISALIGNED_COOKIE_SERVICE, NULL) != 0)
		err(EX_OSERR, "coregister");

	error = 0;
	if (coaccept(misaligned, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		error = errno;

	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	buf = error;
	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	errx(EX_SOFTWARE, "coaccept returned");
}

CHERIBSDTEST(colocation_coaccept_misaligned_cookie,
    "Check that a coaccept with a cookie pointer that is not 16-byte "
    "aligned fails with EINVAL",
    .ct_child_func = misaligned_cookie_callee)
{
	void *target;
	intcap_t buf = 0;
	pid_t pid;

	pid = fork();
	if (pid == -1)
		cheribsdtest_failure_err("fork");

	if (pid == 0)
		cheribsdtest_coexec_child();

	target = wait_for_service(COLOCATION_MISALIGNED_COOKIE_SERVICE, pid);

	cocall_or_fail(target, &buf, sizeof(buf), &buf, sizeof(buf));
	if (buf != EINVAL)
		cheribsdtest_failure_errx("callee's coaccept with a misaligned "
		    "cookie pointer gave errno %jd, expected EINVAL",
		    (intmax_t)buf);

	cheribsdtest_success();
}

CHERIBSDTEST(colocation_captofd_wrong_type,
    "Check that captofd(2) on a capability sealed with the wrong type fails "
    "with EINVAL")
{
	intcap_t buf = 0;
	void *cap;
	int fd;

	cap = cheri_seal(&buf, get_sealcap());
	if (captofd(cap, &fd) != -1)
		cheribsdtest_failure_errx("captofd(2) succeeded");

	if (errno != EINVAL)
		cheribsdtest_failure_errx("captofd(2) failed with errno %d, "
		    "want EINVAL", errno);

	cheribsdtest_success();
}

CHERIBSDTEST(colocation_captofd_bad_fdp,
    "Check that captofd(2) with an fdp that cannot be written fails with "
    "EFAULT and leaves no new descriptor open")
{
	void *cap;
	int fd;
	int free_fd;

	fd = open("/dev/null", O_RDONLY);
	if (fd == -1)
		cheribsdtest_failure_err("open");

	if (capfromfd(&cap, fd) != 0)
		cheribsdtest_failure_err("capfromfd");

	/* captofd(2), like dup(2), allocates the lowest free descriptor. */
	free_fd = dup(fd);
	if (free_fd == -1)
		cheribsdtest_failure_err("dup");

	if (close(free_fd) != 0)
		cheribsdtest_failure_err("close");

	if (captofd(cap, NULL) != -1)
		cheribsdtest_failure_errx("captofd(2) succeeded");

	if (errno != EFAULT)
		cheribsdtest_failure_errx("captofd(2) failed with errno %d, "
		    "expected EFAULT", errno);

	if (fcntl(free_fd, F_GETFD) != -1)
		cheribsdtest_failure_errx("captofd(2) left descriptor %d open",
		    free_fd);

	cheribsdtest_success();
}

CHERIBSDTEST(colocation_capfromfd_bad_capp,
    "Check that capfromfd(2) with a capp that cannot be written fails with "
    "EFAULT and keeps no reference that would hold the file open")
{
	int fds[2];
	char c;

	if (pipe2(fds, O_NONBLOCK) != 0)
		cheribsdtest_failure_err("pipe2");

	if (capfromfd(NULL, fds[1]) != -1)
		cheribsdtest_failure_errx("capfromfd(2) succeeded");

	if (errno != EFAULT)
		cheribsdtest_failure_errx("capfromfd(2) failed with errno %d, "
		    "expected EFAULT", errno);

	if (close(fds[1]) != 0)
		cheribsdtest_failure_err("close");

	/*
	 * The write end stays open while any reference to it remains, so if
	 * capfromfd(2) kept a reference, this read fails with EAGAIN instead
	 * of returning end-of-file.
	 */
	if (read(fds[0], &c, 1) != 0)
		cheribsdtest_failure_err("read did not return end-of-file");

	cheribsdtest_success();
}

static void
scb_perms_check(const char *source, const void *cap)
{
	size_t extra_perms;

	extra_perms = cheri_getperm(cap) & ~CHERI_CAP_USER_DATA_PERMS;
	if (extra_perms != 0)
		cheribsdtest_failure_errx("the capability to the SCB from %s "
		    "has permissions %#zx beyond those of user data", source,
		    extra_perms);
}

CHERIBSDTEST(colocation_scb_perms,
    "Check that the capabilities to an SCB that _cosetup() and "
    "coregister(2) return have no permissions beyond those of user data")
{
	void *code;
	void *data;
	void *target;

	if (_cosetup(COSETUP_COCALL, &code, &data) != 0)
		cheribsdtest_failure_err("_cosetup");

	if (coregister(NULL, &target) != 0)
		cheribsdtest_failure_err("coregister");

	scb_perms_check("_cosetup()", data);
	scb_perms_check("coregister(2)", target);

	cheribsdtest_success();
}

#define	COLOCATION_PID_REPLY_SERVICE	"colocation_pid_reply"

static void __dead2
pid_reply_callee(void)
{
	intcap_t buf = 0;

	if (cosetup(COSETUP_COACCEPT) != 0)
		err(EX_OSERR, "cosetup");

	if (coregister(COLOCATION_PID_REPLY_SERVICE, NULL) != 0)
		err(EX_OSERR, "coregister");

	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	/* B's syscall while hosted on TA; the reply carries the pid it sees. */
	buf = getpid();

	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	errx(EX_SOFTWARE, "second coaccept returned");
}

/*
 * Trace notation, used by the tests below:
 *
 *	A>B	A cocalls B.
 *	A<B	B replies to A, through its next coaccept.
 *	X@	X vacates: the kernel moves X's code back to X's own
 *		thread.  The tests trigger it with a syscall.
 *	TB->A	A's code runs on B's thread TB.
 *	(A)	A is blocked in its cocall.
 *	=>	the state that a step results in, listing only processes
 *		away from home.
 *	|=	the state that the test asserts.
 */

/*
 *	A>B	=> {TA->B, (A)}
 *	B@	|= {TB->B}
 *	A<B	=> {TB->A}
 *	A@	|= {TA->A}
 */
CHERIBSDTEST(colocation_single_client_vacate,
    "Check that a callee's syscall during a cocall and its caller's next "
    "syscall each run as their own process",
    .ct_child_func = pid_reply_callee)
{
	void *target;
	intcap_t buf = 0;
	pid_t pid, my_pid, observed_pid;

	my_pid = getpid();

	pid = fork();
	if (pid == -1)
		cheribsdtest_failure_err("fork");

	if (pid == 0) {
		cheribsdtest_coexec_child();
	} else {
		target = wait_for_service(COLOCATION_PID_REPLY_SERVICE, pid);

		cocall_or_fail(target, &buf, sizeof(buf), &buf, sizeof(buf));

		CHERIBSDTEST_VERIFY2((pid_t)buf == pid,
		    "callee's syscall returned wrong pid: got %d, expected %d",
		    (pid_t)buf, pid);

		/* A's first syscall after the reply, while hosted on TB. */
		observed_pid = getpid();

		CHERIBSDTEST_VERIFY2(observed_pid == my_pid,
		    "caller's syscall returned wrong pid: got %d, expected %d",
		    observed_pid, my_pid);

		cheribsdtest_success();
	}
}

#define	COLOCATION_CALLEE_EXIT_SERVICE	"colocation_callee_exit"

/*
 * cheribsdtest treats a test that exits with 0 or EX_SOFTWARE without
 * setting a result as a harness error.  B exits with 3 instead, so that a
 * kernel bug that kills A rather than B shows as "Child status 3".
 */
#define	COLOCATION_CALLEE_EXIT_STATUS	3

static void
colocation_callee_exit_callee(void)
{
	intcap_t buf = 0;

	if (cosetup(COSETUP_COACCEPT) != 0)
		err(EX_OSERR, "cosetup");

	if (coregister(COLOCATION_CALLEE_EXIT_SERVICE, NULL) != 0)
		err(EX_OSERR, "coregister");

	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	/*
	 * Not exit(3), which can call other syscalls first, such as a write
	 * to flush stdio.  The first of them would move B's code back to TB,
	 * so B would not exit while hosted.
	 */
	_exit(COLOCATION_CALLEE_EXIT_STATUS);
}

/*
 *	A>B	=> {TA->B, (A)}
 *	B exits	|= {TA->A}
 *
 * Property under test: when B exits while hosted on TA, A's cocall fails with
 * ENOLINK and A's next syscall runs as A.  B exits with the status it passed
 * to _exit(2).
 */
CHERIBSDTEST(colocation_callee_exit_while_hosted,
    "Check that a caller gets ENOLINK from its cocall when its callee exits "
    "while hosted",
    .ct_child_func = colocation_callee_exit_callee,
    .ct_xfail_reason =
	"When a hosted callee exits, nothing wakes its caller's thread, which "
	"is left vacant in covacate(2)")
{
	void *target;
	intcap_t buf = 0;
	ssize_t received;
	pid_t pid, my_pid, observed_pid;
	int status;

	my_pid = getpid();

	pid = fork();
	if (pid == -1)
		cheribsdtest_failure_err("fork");

	if (pid == 0) {
		cheribsdtest_coexec_child();
	} else {
		target = wait_for_service(COLOCATION_CALLEE_EXIT_SERVICE, pid);

		received = cocall(target, &buf, sizeof(buf), &buf, sizeof(buf));

		CHERIBSDTEST_VERIFY2(received == -1 && errno == ENOLINK,
		    "cocall returned %zd with errno %d, expected ENOLINK",
		    received, errno);

		/* A's first syscall after the cocall. */
		observed_pid = getpid();

		CHERIBSDTEST_VERIFY2(observed_pid == my_pid,
		    "getpid() returned %d, expected %d", observed_pid, my_pid);

		/*
		 * WNOWAIT leaves B a zombie, so its pid cannot be reused before
		 * the atexit handler from wait_for_service() sends it SIGKILL.
		 */
		if (waitpid(pid, &status, WNOWAIT) != pid)
			cheribsdtest_failure_err("waitpid");

		CHERIBSDTEST_VERIFY2(WIFEXITED(status) &&
		    WEXITSTATUS(status) == COLOCATION_CALLEE_EXIT_STATUS,
		    "callee status 0x%x, expected exit status %d", status,
		    COLOCATION_CALLEE_EXIT_STATUS);

		cheribsdtest_success();
	}
}

#define	COLOCATION_COCALL_AFTER_CALLEE_EXIT_SERVICE \
	"colocation_cocall_after_callee_exit"

static void __dead2
cocall_after_callee_exit_callee(void)
{
	intcap_t buf = 0;

	if (cosetup(COSETUP_COACCEPT) != 0)
		err(EX_OSERR, "cosetup");

	if (coregister(COLOCATION_COCALL_AFTER_CALLEE_EXIT_SERVICE, NULL) != 0)
		err(EX_OSERR, "coregister");

	for (;;) {
		if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
			err(EX_OSERR, "coaccept");
	}
}

CHERIBSDTEST(colocation_cocall_after_callee_exit,
    "Check that a cocall to a callee that has exited fails with ENOLINK",
    .ct_child_func = cocall_after_callee_exit_callee)
{
	void *target;
	intcap_t buf = 0;
	ssize_t received;
	pid_t pid;

	pid = fork();
	if (pid == -1)
		cheribsdtest_failure_err("fork");

	if (pid == 0)
		cheribsdtest_coexec_child();

	target = wait_for_service(COLOCATION_COCALL_AFTER_CALLEE_EXIT_SERVICE,
	    pid);

	/*
	 * A cocall through a target whose SCB is not mapped also fails with
	 * ENOLINK, so check first that a cocall through this target succeeds.
	 */
	cocall_or_fail(target, &buf, sizeof(buf), &buf, sizeof(buf));

	if (kill(pid, SIGKILL) != 0)
		cheribsdtest_failure_err("kill");

	/*
	 * WNOWAIT leaves the callee a zombie, so its pid cannot be reused
	 * before the atexit handler from wait_for_service() sends it SIGKILL.
	 */
	if (waitpid(pid, NULL, WNOWAIT) != pid)
		cheribsdtest_failure_err("waitpid");

	received = cocall(target, &buf, sizeof(buf), &buf, sizeof(buf));

	CHERIBSDTEST_VERIFY2(received == -1 && errno == ENOLINK,
	    "cocall returned %zd with errno %d, expected ENOLINK", received,
	    errno);

	cheribsdtest_success();
}

CHERIBSDTEST(colocation_cocall_after_fork,
    "Check that a cocall to a target inherited across fork() fails with "
    "ENOLINK",
    .ct_child_func = pid_reply_callee)
{
	void *target;
	intcap_t buf = 0;
	pid_t callee, child;
	int status;

	callee = fork();
	if (callee == -1)
		cheribsdtest_failure_err("fork");

	if (callee == 0)
		cheribsdtest_coexec_child();

	target = wait_for_service(COLOCATION_PID_REPLY_SERVICE, callee);

	child = fork();
	if (child == -1)
		cheribsdtest_failure_err("fork");

	if (child == 0) {
		/*
		 * fork() leaves the parent's SCB out of the child's address
		 * space, so the child needs an SCB of its own.
		 */
		if (cosetup(COSETUP_COCALL) != 0)
			_exit(EX_OSERR);

		if (cocall(target, &buf, sizeof(buf), &buf,
		    sizeof(buf)) != -1 || errno != ENOLINK)
			_exit(EXIT_FAILURE);

		_exit(0);
	}

	if (waitpid(child, &status, 0) != child)
		cheribsdtest_failure_err("waitpid");

	CHERIBSDTEST_VERIFY2(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child status 0x%x", status);

	cheribsdtest_success();
}

static void
fork_without_cosetup_check_returned_enolink(const char *call, ssize_t ret)
{

	if (ret != -1)
		errx(EX_SOFTWARE, "%s returned %zd, expected -1", call, ret);

	if (errno != ENOLINK)
		errx(EX_SOFTWARE, "%s failed with errno %d, expected ENOLINK",
		    call, errno);
}

static void __dead2
fork_without_cosetup_child(void)
{
	intcap_t buf = 0;

	/*
	 * The switcher accesses the caller's SCB before it touches the target,
	 * so the target is never used and can be NULL.
	 */
	fork_without_cosetup_check_returned_enolink("cocall",
	    cocall(NULL, &buf, sizeof(buf), &buf, sizeof(buf)));

	fork_without_cosetup_check_returned_enolink("coaccept",
	    coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)));

	exit(0);
}

CHERIBSDTEST(colocation_fork_without_cosetup,
    "Check that cocall() and coaccept() fail with ENOLINK in a child of "
    "fork() that has not called cosetup() but inherited its parent's "
    "cosetup() context")
{
	pid_t child;
	int status;

	if (cosetup(COSETUP_COCALL) != 0)
		cheribsdtest_failure_err("cosetup");

	if (cosetup(COSETUP_COACCEPT) != 0)
		cheribsdtest_failure_err("cosetup");

	child = fork();
	if (child == -1)
		cheribsdtest_failure_err("fork");

	if (child == 0)
		fork_without_cosetup_child();

	if (waitpid(child, &status, 0) != child)
		cheribsdtest_failure_err("waitpid");

	CHERIBSDTEST_VERIFY2(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child status 0x%x", status);

	cheribsdtest_success();
}

/*
 * Without RFMEM, rfork(0) gives a colocated process its own copy of the
 * shared address space, or refuses to.  Either way, the process must still be
 * able to make a syscall.
 */
static void __dead2
colocation_rfork_with_scb_child(void)
{

	if (cosetup(COSETUP_COCALL) != 0)
		err(EX_OSERR, "cosetup");

	(void)rfork(0);
	(void)getpid();
	exit(0);
}

CHERIBSDTEST(colocation_rfork_with_scb,
    "Check that a colocated process with an SCB can make a syscall after "
    "rfork(0)",
    .ct_child_func = colocation_rfork_with_scb_child)
{
	pid_t child;
	int status;

	child = fork();
	if (child == -1)
		cheribsdtest_failure_err("fork");

	if (child == 0)
		cheribsdtest_coexec_child();

	if (waitpid(child, &status, 0) != child)
		cheribsdtest_failure_err("waitpid");

	CHERIBSDTEST_VERIFY2(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child status 0x%x", status);

	cheribsdtest_success();
}

/*
 * A test child normally reports its result through ccsp, a page that it
 * shares with the test process.  A coexec child is a new program with no
 * pointer to that page, so cheribsdtest_failure_*() cannot report from it.
 * This function therefore reports errors with err(3), and the test reads
 * them from the child's exit status.
 */
static void *
child_wait_for_service(const char *service)
{
	void *target;
	int error;

	if (cosetup(COSETUP_COCALL) != 0)
		err(EX_OSERR, "cosetup_cocall");

	while ((error = colookup(service, &target)) != 0 && errno == ESRCH)
		usleep(1000);
	if (error != 0)
		err(EX_OSERR, "colookup");

	return (target);
}

static void __dead2
report_pid_after_barrier(volatile int *barrier, pid_t my_pid)
{
	/*
	 * The wait makes no syscall, because a syscall would move the caller's
	 * code back to its own thread before the check.
	 */
	while (barrier != NULL && *barrier)
		;
	exit(getpid() == my_pid ? 0 : EX_SOFTWARE);
}

static void __dead2
report_pid_release_then_hold(volatile int *barrier)
{
	if (barrier != NULL)
		*barrier = 0;

	/*
	 * Only the child that reports the verdict exits, so this caller loops
	 * until its parent kills it.  Sleeping would not work: sleep(3) and
	 * pause(3) make a syscall, which moves the caller's code back to its
	 * own thread and changes the state that the reporting child checks.
	 */
	for (;;)
		;
}

/* True for the one child that wins the race to coregister the service. */
static bool
coregister_wins(const char *service)
{
	if (cosetup(COSETUP_COACCEPT) != 0)
		err(EX_OSERR, "cosetup_coaccept");

	if (coregister(service, NULL) == 0)
		return (true);

	if (errno != EEXIST)
		err(EX_OSERR, "coregister");

	return (false);
}

/*
 * The multi-client tests run three colocated processes in one vmspace: B is
 * the callee (the coregister winner), and A and C are callers, with kernel
 * threads TA, TB, and TC.  A is the incumbent: the first caller B replies to,
 * left hosted on TB.  C is the newcomer: the second caller, which cocalls B
 * while A's code still runs on TB.  B assigns each caller its role through
 * the cocall buffer.  All three children run the test's child function.
 */
enum co_message {
	CO_INCUMBENT = 1,	/* not 0, so an unwritten buffer matches none */
	CO_NEWCOMER,

	/* A verdict that a callee relays to a caller. */
	CO_PASS,
	CO_FAIL,
};

struct caller_message {
	volatile int	*barrier;
	enum co_message	 role;
};

#define	COLOCATION_SERVED_INCUMBENT_SERVICE	"colocation_served_incumbent"

static void __dead2
served_incumbent_callee(void)
{
	/* Lowered by the newcomer once its cocall has returned. */
	static volatile int barrier = 1;

	struct caller_message msg;
	int cocall_count;

	cocall_count = 0;
	for (;;) {
		msg.barrier = &barrier;
		/*
		 * 1, not 0: coaccept() replies to the previous call, so the
		 * first caller gets its reply from the second coaccept().
		 */
		msg.role = (cocall_count == 1) ? CO_INCUMBENT : CO_NEWCOMER;

		if (coaccept(NULL, &msg, sizeof(msg), &msg, sizeof(msg)) < 0)
			err(EX_OSERR, "coaccept");

		/*
		 * Any syscall would do.  It moves B's code back to its own
		 * thread TB, where B then replies.
		 */
		(void)getpid();

		cocall_count++;
	}
}

static void
colocation_served_incumbent_child(void)
{
	struct caller_message msg;
	void *target;
	pid_t my_pid;

	if (coregister_wins(COLOCATION_SERVED_INCUMBENT_SERVICE))
		served_incumbent_callee();	/* callee B */

	target = child_wait_for_service(COLOCATION_SERVED_INCUMBENT_SERVICE);

	my_pid = getpid();

	msg.barrier = NULL;
	msg.role = 0;
	if (cocall(target, &msg, sizeof(msg), &msg, sizeof(msg)) < 0)
		err(EX_OSERR, "cocall");

	if (msg.role == CO_INCUMBENT)
		report_pid_after_barrier(msg.barrier, my_pid);	/* A */
	else
		report_pid_release_then_hold(msg.barrier);	/* C */
}

static void
kill_colocation_children(const pid_t *children, int nchildren,
    pid_t reaped_child)
{
	int i;

	/*
	 * A child cannot die while another child's code runs on its thread,
	 * so reaping one before killing the others can hang.
	 */
	for (i = 0; i < nchildren; i++) {
		/* The reaped child's pid may have been recycled. */
		if (children[i] != reaped_child)
			(void)kill(children[i], SIGKILL);
	}

	for (i = 0; i < nchildren; i++) {
		if (children[i] != reaped_child)
			(void)waitpid(children[i], NULL, 0);
	}
}

/*
 * Forks nchildren that coexec into this vmspace and run the test's child
 * function.  Exactly one child exits, with the verdict: status zero passes.
 * If the test passes, the rest are killed.  If it fails, they are left
 * running, because killing a colocated process during a cocall can hang or
 * panic the kernel before cheribsdtest reports the verdict; cheribsdtest
 * kills them afterwards.
 */
static void
run_colocated_children(int nchildren, const char *failure_message)
{
	pid_t children[8], reaped_child;
	int i, status;

	CHERIBSDTEST_VERIFY2(nchildren <= (int)nitems(children),
	    "nchildren %d too large", nchildren);

	for (i = 0; i < nchildren; i++) {
		children[i] = fork();
		if (children[i] == -1)
			cheribsdtest_failure_err("fork %d", i);

		if (children[i] == 0)
			cheribsdtest_coexec_child();
	}

	reaped_child = wait(&status);

	CHERIBSDTEST_VERIFY2(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "%s: child pid %d status 0x%x", failure_message,
	    reaped_child, status);

	kill_colocation_children(children, nchildren, reaped_child);
	cheribsdtest_success();
}

/*
 *	A>B
 *	B@
 *	A<B	=> {TB->A}
 *	C>B	=> {TB->A, TC->B, (C)}
 *	B@
 *	C<B
 *	A@	|= {TA->A}
 *
 * The newcomer has been served (C<B) before the incumbent's syscall.  Property
 * under test: the incumbent's later syscall still vacates it back onto its
 * own thread TA.
 */
CHERIBSDTEST(colocation_served_incumbent_vacate,
    "Check that, after a second caller has been served by the same callee, "
    "the first caller's next syscall runs on its own thread as itself "
    "(multi-client cocall)",
    .ct_child_func = colocation_served_incumbent_child,
    .ct_xfail_reason =
	"Multi-client cocall is not yet supported: there is no mechanism to "
	"send the callee's code home while the first caller's code occupies "
	"its home thread")
{
	run_colocated_children(3, "incumbent saw the wrong pid");
}

#define	COLOCATION_PENDING_CALLEE_SERVICE	"colocation_pending_callee"

static void __dead2
pending_callee_callee(void)
{
	intcap_t buf;
	pid_t my_pid, observed_pid;
	int cocall_count;

	my_pid = getpid();

	cocall_count = 0;
	buf = CO_INCUMBENT;
	for (;;) {
		if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
			err(EX_OSERR, "coaccept");

		cocall_count++;

		/*
		 * Serving A, this moves B back to TB before the reply.  Serving
		 * C, B runs on TC while TB hosts A, so the kernel must evict A
		 * to move B back, and the syscall must then run as B.
		 */
		observed_pid = getpid();

		if (cocall_count == 1)
			buf = CO_INCUMBENT;
		else
			buf = (observed_pid == my_pid) ? CO_PASS : CO_FAIL;
	}
}

static void
colocation_pending_callee_child(void)
{
	intcap_t buf;
	void *target;
	pid_t my_pid;

	if (coregister_wins(COLOCATION_PENDING_CALLEE_SERVICE))
		pending_callee_callee();	/* callee B */

	target = child_wait_for_service(COLOCATION_PENDING_CALLEE_SERVICE);

	my_pid = getpid();

	buf = 0;
	if (cocall(target, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "cocall");

	switch ((int)buf) {
	case CO_INCUMBENT:	/* A */
		report_pid_release_then_hold(NULL);
	case CO_PASS:		/* C, after B's check passed */
		report_pid_after_barrier(NULL, my_pid);
	case CO_FAIL:		/* C, after B's check failed */
		exit(EX_SOFTWARE);
	default:
		errx(EX_SOFTWARE, "unexpected verdict %d", (int)buf);
	}
}

/*
 *	A>B
 *	B@
 *	A<B	=> {TB->A}
 *	C>B	=> {TB->A, TC->B, (C)}
 *	B@	|= {TB->B}
 *	C<B
 *	C@	|= {TC->C}
 *
 * Property under test: the callee's own syscall while serving the newcomer
 * must vacate B back onto its home thread TB and run in B's process context,
 * which requires evicting the incumbent hosted on TB.  The newcomer's syscall
 * after the reply must then run as C.
 */
CHERIBSDTEST(colocation_pending_callee_vacate,
    "Check that, with a first caller hosted on the callee's thread, the "
    "callee's syscall while it serves a second caller runs as the callee, "
    "and the second caller's next syscall runs as the second caller "
    "(multi-client cocall)",
    .ct_child_func = colocation_pending_callee_child,
    .ct_xfail_reason =
	"Multi-client cocall is not yet supported: there is no mechanism to "
	"send the callee's code home while the first caller's code occupies "
	"its home thread")
{
	run_colocated_children(3, "callee saw the wrong pid");
}

#define	COLOCATION_PENDING_INCUMBENT_SERVICE	"colocation_pending_incumbent"

static void __dead2
pending_incumbent_callee(void)
{
	static volatile int barrier = 1;

	struct caller_message msg;
	int cocall_count;

	cocall_count = 0;
	for (;;) {
		msg.barrier = &barrier;
		msg.role = (cocall_count == 1) ? CO_INCUMBENT : CO_NEWCOMER;

		if (coaccept(NULL, &msg, sizeof(msg), &msg, sizeof(msg)) < 0)
			err(EX_OSERR, "coaccept");

		if (cocall_count == 0) {
			/*
			 * Any syscall would do.  It moves B's code back to
			 * its own thread TB, where B then replies.
			 */
			(void)getpid();
			cocall_count++;
		} else {
			/* Release A without a syscall, which would move B. */
			barrier = 0;

			/* Never reply, so that C's cocall stays pending. */
			for (;;)
				;
		}
	}
}

static void
colocation_pending_incumbent_child(void)
{
	struct caller_message msg;
	void *target;
	pid_t my_pid;

	if (coregister_wins(COLOCATION_PENDING_INCUMBENT_SERVICE))
		pending_incumbent_callee();	/* callee B */

	target = child_wait_for_service(COLOCATION_PENDING_INCUMBENT_SERVICE);

	my_pid = getpid();

	msg.barrier = NULL;
	msg.role = 0;
	if (cocall(target, &msg, sizeof(msg), &msg, sizeof(msg)) < 0)
		err(EX_OSERR, "cocall");

	/*
	 * B never replies to C, so only A gets here.  A reports the verdict:
	 * its syscall must run as A.
	 */
	if (msg.role != CO_INCUMBENT)
		errx(EX_SOFTWARE, "newcomer's cocall returned");

	report_pid_after_barrier(msg.barrier, my_pid);
}

/*
 *	A>B
 *	B@
 *	A<B	=> {TB->A}
 *	C>B	=> {TB->A, TC->B, (C)}
 *	A@	|= {TA->A}
 *
 * Property under test: a newcomer whose cocall is still pending must not
 * prevent the incumbent's syscall from vacating back to its own thread.
 */
CHERIBSDTEST(colocation_pending_incumbent_vacate,
    "Check that, while a second caller's cocall to the same callee is still "
    "pending, the first caller's next syscall runs on its own thread as "
    "itself (multi-client cocall)",
    .ct_child_func = colocation_pending_incumbent_child)
{
	run_colocated_children(3, "incumbent saw the wrong pid");
}

#define	COLOCATION_NESTED_LEAF_SERVICE		"colocation_nested_leaf"
#define	COLOCATION_NESTED_MIDDLE_SERVICE	"colocation_nested_middle"

static void __dead2
nested_leaf_callee(void)
{
	intcap_t buf;
	pid_t my_pid, observed_pid;

	my_pid = getpid();

	buf = CO_FAIL;
	for (;;) {
		if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
			err(EX_OSERR, "coaccept");

		observed_pid = getpid();
		buf = (observed_pid == my_pid) ? CO_PASS : CO_FAIL;
	}
}

static void __dead2
nested_middle_callee(void)
{
	intcap_t buf, leaf_buf;
	void *cocall_code;
	void *cocall_data;
	void *leaf;
	pid_t my_pid, observed_pid;

	leaf = child_wait_for_service(COLOCATION_NESTED_LEAF_SERVICE);

	/*
	 * cosetup() keeps the sealed pair in variables private to libsys, so
	 * get a copy with the raw syscall.
	 */
	if (_cosetup(COSETUP_COCALL, &cocall_code, &cocall_data) != 0)
		err(EX_OSERR, "_cosetup");

	my_pid = getpid();

	buf = CO_FAIL;
	for (;;) {
		if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
			err(EX_OSERR, "coaccept");

		leaf_buf = 0;

		/*
		 * The switcher returns EAGAIN until D waits in its first
		 * coaccept.  cocall() retries after __usleep(), whose syscall
		 * would move B's code back to TB and turn the chain into two
		 * separate round trips, so retry here without a syscall.
		 */
		while (_cocall(cocall_code, cocall_data, leaf, &leaf_buf,
		    sizeof(leaf_buf), &leaf_buf, sizeof(leaf_buf)) < 0) {
			if (errno != EAGAIN)
				err(EX_OSERR, "_cocall");
		}

		observed_pid = getpid();
		buf = (observed_pid == my_pid && (int)leaf_buf == CO_PASS) ?
		    CO_PASS : CO_FAIL;
	}
}

static void
colocation_nested_chain_child(void)
{
	void *target;
	intcap_t buf;
	pid_t my_pid, observed_pid;
	int error;

	if (cosetup(COSETUP_COACCEPT) != 0)
		err(EX_OSERR, "cosetup_coaccept");

	/* Leaf callee D wins this; middle B and outer A fall through. */
	error = coregister(COLOCATION_NESTED_LEAF_SERVICE, NULL);
	if (error == 0)
		nested_leaf_callee();		/* callee D */
	if (errno != EEXIST)
		err(EX_OSERR, "coregister leaf");

	error = coregister(COLOCATION_NESTED_MIDDLE_SERVICE, NULL);
	if (error == 0)
		nested_middle_callee();		/* callee B, caller of D */
	if (errno != EEXIST)
		err(EX_OSERR, "coregister middle");

	/* Both services taken: we are the outermost caller A. */
	target = child_wait_for_service(COLOCATION_NESTED_MIDDLE_SERVICE);

	my_pid = getpid();

	buf = 0;
	if (cocall(target, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "cocall");

	observed_pid = getpid();
	exit((observed_pid == my_pid && (int)buf == CO_PASS) ? 0 : EX_SOFTWARE);
}

/*
 * Three colocated processes with kernel threads TA, TB, and TD: D is the
 * leaf callee, B the middle (callee of A, caller of D), and A the outermost
 * caller.  B's cocall to D returns before B replies to A (B<D before A<B),
 * so each callee serves one caller at a time.
 *
 *	A>B	=> {TA->B, (A)}
 *	B>D	=> {TA->D, (A), (B)}
 *	D@	|= {TD->D}
 *	B<D	=> {TD->B, (A)}
 *	B@	|= {TB->B}
 *	A<B	=> {TB->A}
 *	A@	|= {TA->A}
 *
 * Property under test: D@, B@, and A@ each move their code back to its own
 * thread, so that the syscall runs as that process.
 */
CHERIBSDTEST(colocation_nested_chain_vacate,
    "Check that a strictly nested cocall chain (A calls B, B calls D) "
    "preserves each process's identity across the nested cocalls and returns",
    .ct_child_func = colocation_nested_chain_child)
{
	run_colocated_children(3, "nested chain saw the wrong pid");
}

#define	COLOCATION_NESTED_INCUMBENT_MIDDLE_SERVICE \
	"colocation_nested_incumbent_middle"
#define	COLOCATION_NESTED_INCUMBENT_LEAF_SERVICE \
	"colocation_nested_incumbent_leaf"

static void __dead2
nested_incumbent_middle_callee(void)
{
	/*
	 * A waits on this barrier with plain loads, because a syscall would
	 * move A's code back to TA too early.  It starts at 1, and B releases
	 * A by storing D's verdict, CO_PASS or CO_FAIL, neither of which is
	 * 1.  One store both releases A and carries the verdict, so A cannot
	 * see the release before the verdict.
	 */
	static volatile int barrier = 1;

	struct caller_message msg;
	intcap_t leaf_buf;
	void *cocall_code;
	void *cocall_data;
	void *leaf;
	int cocall_count;

	leaf = child_wait_for_service(COLOCATION_NESTED_INCUMBENT_LEAF_SERVICE);

	/*
	 * cosetup() keeps the sealed pair in variables private to libsys, so
	 * get a copy with the raw syscall.
	 */
	if (_cosetup(COSETUP_COCALL, &cocall_code, &cocall_data) != 0)
		err(EX_OSERR, "_cosetup");

	cocall_count = 0;
	for (;;) {
		/*
		 * 1, not 0: coaccept() replies to the previous call, so the
		 * first caller gets its reply from the second coaccept().
		 */
		msg.role = (cocall_count == 1) ? CO_INCUMBENT : CO_NEWCOMER;
		msg.barrier = (cocall_count == 1) ? &barrier : NULL;

		if (coaccept(NULL, &msg, sizeof(msg), &msg, sizeof(msg)) < 0)
			err(EX_OSERR, "coaccept");

		if (cocall_count == 1) {
			/*
			 * B is serving C, on C's thread TC, while TB still
			 * hosts A.  Call D in that state.
			 */
			leaf_buf = 0;

			/*
			 * The switcher returns EAGAIN until D waits in its
			 * first coaccept.  cocall() retries after __usleep(),
			 * whose syscall would move B's code back to TB before
			 * the nested call, so retry here without a syscall.
			 */
			while (_cocall(cocall_code, cocall_data, leaf,
			    &leaf_buf, sizeof(leaf_buf), &leaf_buf,
			    sizeof(leaf_buf)) < 0) {
				if (errno != EAGAIN)
					err(EX_OSERR, "_cocall");
			}

			barrier = (int)leaf_buf;
		}

		/*
		 * Any syscall would do.  It moves B's code back to its own
		 * thread TB, where B then replies.
		 */
		(void)getpid();

		cocall_count++;
	}
}

static void __dead2
report_pid_verdict_after_barrier(volatile int *barrier, pid_t my_pid)
{
	int verdict;

	/*
	 * The wait makes no syscall, because a syscall would move the
	 * caller's code back to its own thread before the check.
	 */
	while ((verdict = *barrier) == 1)
		;

	exit((getpid() == my_pid && verdict == CO_PASS) ? 0 : EX_SOFTWARE);
}

static void
colocation_nested_incumbent_child(void)
{
	struct caller_message msg;
	void *target;
	pid_t my_pid;
	int error;

	if (cosetup(COSETUP_COACCEPT) != 0)
		err(EX_OSERR, "cosetup_coaccept");

	/* Leaf D wins first; middle B next; the two callers fall through. */
	error = coregister(COLOCATION_NESTED_INCUMBENT_LEAF_SERVICE, NULL);
	if (error == 0)
		nested_leaf_callee();		/* callee D */
	if (errno != EEXIST)
		err(EX_OSERR, "coregister leaf");

	error = coregister(COLOCATION_NESTED_INCUMBENT_MIDDLE_SERVICE, NULL);
	if (error == 0)
		nested_incumbent_middle_callee();	/* callee B */
	if (errno != EEXIST)
		err(EX_OSERR, "coregister middle");

	/* Both services taken: we are a caller (incumbent A or newcomer C). */
	target = child_wait_for_service(
	    COLOCATION_NESTED_INCUMBENT_MIDDLE_SERVICE);

	my_pid = getpid();

	msg.barrier = NULL;
	msg.role = 0;
	if (cocall(target, &msg, sizeof(msg), &msg, sizeof(msg)) < 0)
		err(EX_OSERR, "cocall");

	if (msg.role == CO_INCUMBENT)
		report_pid_verdict_after_barrier(msg.barrier, my_pid);	/* A */
	else
		report_pid_release_then_hold(NULL);			/* C */
}

/*
 * Four colocated processes share one vmspace: B is the middle callee, D the
 * leaf callee, and A and C are callers (kernel threads TA, TB, TC, TD).  A is
 * the incumbent: served first and left hosted on B's thread TB.  C is the
 * newcomer.  While B serves C, running on TC, it makes a nested cocall to D,
 * so two processes are hosted at the same time: TB hosts A, and TC hosts D.
 * Steps joined by commas are not ordered by the test; the property holds in
 * any order.
 *
 *	A>B
 *	B@
 *	A<B	=> {TB->A}
 *	C>B	=> {TB->A, TC->B, (C)}
 *	B>D	=> {TB->A, TC->D, (C), (B)}
 *	D@	|= {TD->D}
 *	B<D	=> {TB->A, TD->B, (C)}	; carries D's verdict, releases A
 *	B@, C<B, A@	|= {TA->A}
 *
 * Property under test: D@ and A@ each move their code back to its own
 * thread, so that the syscall runs as that process.
 */
CHERIBSDTEST(colocation_nested_incumbent_vacate,
    "Check that, when the callee makes a nested cocall while it serves a "
    "second caller, with a first caller hosted on its thread, the nested "
    "callee's syscall and the first caller's next syscall each run as their "
    "own process (multi-client cocall)",
    .ct_child_func = colocation_nested_incumbent_child)
{
	run_colocated_children(4, "incumbent saw the wrong pid");
}

#define	COLOCATION_SIGNAL_HOSTED_SERVICE	"colocation_signal_hosted"

static void __dead2
signal_hosted_callee(void)
{
	intcap_t buf = 0;

	for (;;) {
		if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
			err(EX_OSERR, "coaccept");

		/*
		 * Any syscall would do.  It moves B's code back to its own
		 * thread TB, where B then replies.
		 */
		(void)getpid();
	}
}

/* How far A has got in one attempt when the signal arrives. */
enum signal_hosted_state {
	SIGNAL_HOSTED_CALLING,		/* before the spin loop */
	SIGNAL_HOSTED_SPINNING,		/* in the spin loop, hosted on TB */
	SIGNAL_HOSTED_TOO_EARLY,	/* signal came before the spin loop */
};

/*
 * A signal handler cannot be given an argument of our own, so A passes
 * the handler what it needs here.
 */
static struct {
	_Atomic int		state;		/* enum signal_hosted_state */
	pid_t			pid;
	volatile ptraddr_t	spin_pc;
} signal_hosted_handler_args;

static ptraddr_t
interrupted_pc(const ucontext_t *uc)
{
#if defined(__aarch64__)
	return ((ptraddr_t)uc->uc_mcontext.mc_capregs.cap_elr);
#elif defined(__riscv)
	return ((ptraddr_t)uc->uc_mcontext.mc_capregs.cp_sepcc);
#else
#error "what architecture is this?"
#endif
}

/*
 * A spins here, with no syscall, so that its code stays on TB until the
 * signal arrives.  Returns only if the signal came before the spin loop.
 */
static void
signal_hosted_spin(void)
{
	int expected;

	/*
	 * The handler compares this label's address with the PC where the
	 * signal interrupted A.  On Morello, the address of C64 code, such as
	 * this label, has bit 0 set, which tells a jump to switch to C64.  The
	 * jump clears the bit, so the PC never has it, and hence it is cleared
	 * here too.
	 */
	signal_hosted_handler_args.spin_pc = (ptraddr_t)&&spin & ~(ptraddr_t)1;

	expected = SIGNAL_HOSTED_CALLING;
	if (!atomic_compare_exchange_strong(&signal_hosted_handler_args.state,
	    &expected, SIGNAL_HOSTED_SPINNING))
		return;

spin:
	goto spin;
}

static void
signal_hosted_handler(int sig __unused, siginfo_t *info __unused, void *arg)
{
	int expected;

	/*
	 * If the signal comes before A's code is hosted, this attempt tests
	 * nothing.  Record that, so that A makes the cocall again.
	 */
	expected = SIGNAL_HOSTED_CALLING;
	if (atomic_compare_exchange_strong(&signal_hosted_handler_args.state,
	    &expected, SIGNAL_HOSTED_TOO_EARLY))
		return;

	if (interrupted_pc(arg) != signal_hosted_handler_args.spin_pc)
		_exit(EX_SOFTWARE);

	_exit(getpid() == signal_hosted_handler_args.pid ? 0 : EX_SOFTWARE);
}

static void
colocation_signal_while_hosted_child(void)
{
	struct sigaction sa;
	intcap_t buf;
	void *target;

	if (coregister_wins(COLOCATION_SIGNAL_HOSTED_SERVICE))
		signal_hosted_callee();	/* callee B */

	target = child_wait_for_service(COLOCATION_SIGNAL_HOSTED_SERVICE);
	signal_hosted_handler_args.pid = getpid();

	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = signal_hosted_handler;
	sa.sa_flags = SA_SIGINFO;
	sigemptyset(&sa.sa_mask);
	if (sigaction(SIGALRM, &sa, NULL) != 0)
		err(EX_OSERR, "sigaction");

	/*
	 * The timer is armed before the cocall, because a syscall after it
	 * would move A's code back to TA.
	 */
	for (;;) {
		atomic_store(&signal_hosted_handler_args.state,
		    SIGNAL_HOSTED_CALLING);
		alarm(1);

		buf = 0;
		if (cocall(target, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
			err(EX_OSERR, "cocall");

		signal_hosted_spin();
	}
}

/*
 * Two colocated processes share one vmspace: B is the callee (the coregister
 * winner) and A is the caller, with kernel threads TA and TB.
 *
 *	A>B
 *	B@
 *	A<B	=> {TB->A}
 *	SIGALRM to A
 *
 * Property under test: A's handler interrupts A's code in its spin loop, and
 * runs as A.
 */
CHERIBSDTEST(colocation_signal_while_hosted,
    "Check that a signal to a process whose code is hosted on another thread "
    "reaches its handler, which interrupts that code and runs as the process",
    .ct_child_func = colocation_signal_while_hosted_child,
    .ct_xfail_reason =
	"Nothing yet sends a hosted process's code home when a signal arrives, "
	"so the kernel holds the signal until that code makes a syscall, which "
	"here it never does")
{
	run_colocated_children(2, "signal not delivered to hosted code");
}

#define	COLOCATION_FAULT_HOSTED_SERVICE	"colocation_fault_hosted"
#define	FAULT_HOSTED_ADD_COUNT		10

/*
 * Adds 1 to a zeroed register FAULT_HOSTED_ADD_COUNT times, then loads through
 * an untagged capability, which faults.
 *
 * The kernel sends B's code home, where it resumes at the load and faults
 * again.  Only this second fault reaches the handler.
 *
 * If B's code resumes up to FAULT_HOSTED_ADD_COUNT instructions early, some
 * adds run again and leave more than FAULT_HOSTED_ADD_COUNT in the register.
 */
static void
fault_hosted_count_and_fault(void)
{
	intcap_t buf = 0;
	const void *untagged;

	untagged = cheri_cleartag(&buf);

#if defined(__aarch64__)
	__asm__ __volatile__ (
	    "mov x19, xzr\n\t"
	    ".rept " __XSTRING(FAULT_HOSTED_ADD_COUNT) "\n\t"
	    "add x19, x19, #1\n\t"
	    ".endr\n\t"
	    "ldr x9, [%0]"
	    : : "C" (untagged) : "x9", "x19");
#elif defined(__riscv)
	__asm__ __volatile__ (
	    "li s1, 0\n\t"
	    ".rept " __XSTRING(FAULT_HOSTED_ADD_COUNT) "\n\t"
	    "addi s1, s1, 1\n\t"
	    ".endr\n\t"
	    "cld t0, 0(%0)"
	    : : "C" (untagged) : "t0", "s1");
#else
#error "what architecture is this?"
#endif
}

static uint64_t
fault_hosted_count_at_fault(const ucontext_t *uc)
{
#if defined(__aarch64__)
	return ((uint64_t)uc->uc_mcontext.mc_capregs.cap_x[19]);
#elif defined(__riscv)
	return ((uint64_t)uc->uc_mcontext.mc_capregs.cp_cs[1]);
#else
#error "what architecture is this?"
#endif
}

static void
fault_hosted_handler(int sig __unused, siginfo_t *info, void *arg)
{
	/*
	 * For SIGPROT, si_addr is the address of the faulting instruction,
	 * so the PC that the signal interrupted should be that address.
	 */
	_exit(interrupted_pc(arg) == (ptraddr_t)info->si_addr &&
	    fault_hosted_count_at_fault(arg) == FAULT_HOSTED_ADD_COUNT ?
	    0 : EX_SOFTWARE);
}

static void __dead2
fault_hosted_callee(void)
{
	struct sigaction sa;
	intcap_t buf = 0;

	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = fault_hosted_handler;
	sa.sa_flags = SA_SIGINFO;
	sigemptyset(&sa.sa_mask);
	if (sigaction(SIGPROT, &sa, NULL) != 0)
		err(EX_OSERR, "sigaction");

	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	/*
	 * No syscall has sent B's code home since A's cocall, so the load
	 * faults on TA.
	 */
	fault_hosted_count_and_fault();

	errx(EX_SOFTWARE, "a load through an untagged capability succeeded");
}

static void
colocation_fault_while_hosted_child(void)
{
	intcap_t buf = 0;
	void *target;

	if (coregister_wins(COLOCATION_FAULT_HOSTED_SERVICE))
		fault_hosted_callee();		/* callee B */

	target = child_wait_for_service(COLOCATION_FAULT_HOSTED_SERVICE);

	/* B never replies: its handler exits with the verdict. */
	if (cocall(target, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "cocall");

	errx(EX_SOFTWARE, "the callee replied");
}

/*
 * Two colocated processes share one vmspace: B is the callee (the coregister
 * winner) and A is the caller, with kernel threads TA and TB.
 *
 *	A>B	=> {TA->B, (A)}
 *	B faults
 *
 * Property under test: the fault interrupts B's code at the faulting
 * instruction, and B's handler runs.
 */
CHERIBSDTEST(colocation_fault_while_hosted,
    "Check that a fault in hosted code interrupts that code at the faulting "
    "instruction and runs the hosted process's handler",
    .ct_child_func = colocation_fault_while_hosted_child)
{
	run_colocated_children(2, "fault not delivered at the faulting "
	    "instruction");
}

static struct kinfo_proc
kinfo_proc_of(pid_t pid)
{
	struct kinfo_proc kp;
	size_t len;
	int mib[] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, pid };

	len = sizeof(kp);

	/* Uses err(3), so that a coexec child can call this function. */
	if (sysctl(mib, nitems(mib), &kp, &len, NULL, 0) != 0)
		err(EX_OSERR, "sysctl");

	return (kp);
}

static bool
is_asleep_in(pid_t pid, const char *wmesg)
{
	struct kinfo_proc kp;

	kp = kinfo_proc_of(pid);

	/* The kernel cuts a longer wait message to WMESGLEN characters. */
	return (strncmp(kp.ki_wmesg, wmesg, WMESGLEN) == 0);
}

#define	COLOCATION_KILLED_WHILE_HOSTED_SERVICE	"colocation_killed_while_hosted"

static void __dead2
killed_while_hosted_callee(void)
{
	atomic_bool *ready;
	intcap_t buf = 0;

	/* The test process's cocall delivers a pointer to its flag. */
	if (coaccept(NULL, &buf, sizeof(buf), &ready, sizeof(ready)) < 0)
		err(EX_OSERR, "coaccept");

	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	/* On TA.  A syscall would move B's code off TA, so spin without one. */
	atomic_store(ready, true);
	for (;;)
		;
}

/* Exit statuses with which A reports a failed check to the test process. */
#define	KILLED_WHILE_HOSTED_NO_ENOLINK	3
#define	KILLED_WHILE_HOSTED_WRONG_PID	4

static void __dead2
killed_while_hosted_caller(void)
{
	void *target;
	intcap_t buf = 0;
	pid_t my_pid;

	my_pid = getpid();
	target = child_wait_for_service(COLOCATION_KILLED_WHILE_HOSTED_SERVICE);

	if (cocall(target, &buf, sizeof(buf), &buf, sizeof(buf)) >= 0 ||
	    errno != ENOLINK)
		_exit(KILLED_WHILE_HOSTED_NO_ENOLINK);

	/* A's first syscall after the cocall. */
	_exit(getpid() == my_pid ? 0 : KILLED_WHILE_HOSTED_WRONG_PID);
}

static void
colocation_killed_while_hosted_child(void)
{
	if (coregister_wins(COLOCATION_KILLED_WHILE_HOSTED_SERVICE))
		killed_while_hosted_callee();		/* callee B */

	killed_while_hosted_caller();			/* caller A */
}

/*
 * Two colocated processes share the test process P's vmspace: B is the callee
 * and A is the caller, with kernel threads TA and TB.  P cocalls B first, to
 * give B a pointer to the flag that B's code sets once it runs on TA.
 *
 *	P>B
 *	P<B
 *	A>B		=> {TA->B, (A)}
 *	B is killed	|= {TA->A}
 *
 * Property under test: when B is killed while its code runs on TA, A's cocall
 * fails with ENOLINK and A's next syscall runs as A.
 */
CHERIBSDTEST(colocation_callee_killed_while_hosted,
    "Check that a caller gets ENOLINK from its cocall when its callee is "
    "killed while hosted",
    .ct_child_func = colocation_killed_while_hosted_child,
    .ct_xfail_reason =
	"Killing a hosted callee does not stop its code on its caller's "
	"thread, which faults once the callee's memory is unmapped")
{
	atomic_bool ready = false;
	atomic_bool *readyp;
	void *target;
	intcap_t buf = 0;
	pid_t callee, caller, waited;
	int status;

	callee = fork();
	if (callee == -1)
		cheribsdtest_failure_err("fork");

	if (callee == 0)
		cheribsdtest_coexec_child();

	target = wait_for_service(COLOCATION_KILLED_WHILE_HOSTED_SERVICE,
	    callee);

	readyp = &ready;
	cocall_or_fail(target, &readyp, sizeof(readyp), &buf, sizeof(buf));

	caller = fork();
	if (caller == -1)
		cheribsdtest_failure_err("fork");

	if (caller == 0)
		cheribsdtest_coexec_child();

	while (!atomic_load(&ready)) {
		waited = waitpid(caller, &status, WNOHANG);
		if (waited == -1)
			cheribsdtest_failure_err("waitpid");

		if (waited != 0)
			cheribsdtest_failure_errx(
			    "caller ended before its cocall: status 0x%x",
			    status);

		usleep(1000);
	}

	if (kill(callee, SIGKILL) != 0)
		cheribsdtest_failure_err("kill");

	if (waitpid(caller, &status, 0) != caller)
		cheribsdtest_failure_err("waitpid");

	CHERIBSDTEST_VERIFY2(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "caller status 0x%x", status);

	cheribsdtest_success();
}

#define	COLOCATION_COGETCALLERPID_AFTER_CALLER_EXIT_SERVICE \
	"colocation_cogetcallerpid_after_caller_exit"

struct cogetcallerpid_after_caller_exit_shared {
	_Atomic(pid_t)	pid_before_exit;	/* 0 until B stores it */
	atomic_int	error_after_exit;	/* -1 until B stores it */
	atomic_bool	caller_reaped;
};

static void __dead2
cogetcallerpid_after_caller_exit_callee(void)
{
	struct cogetcallerpid_after_caller_exit_shared *shared;
	intcap_t buf = 0;
	pid_t pid;

	/* The test process's cocall delivers a pointer to the shared fields. */
	if (coaccept(NULL, &buf, sizeof(buf), &shared, sizeof(shared)) < 0)
		err(EX_OSERR, "coaccept");

	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	if (cogetcallerpid(&pid) != 0)
		pid = -1;
	atomic_store(&shared->pid_before_exit, pid);

	while (!atomic_load(&shared->caller_reaped))
		usleep(1000);

	atomic_store(&shared->error_after_exit,
	    cogetcallerpid(&pid) == 0 ? 0 : errno);

	for (;;)
		pause();
}

static void __dead2
cogetcallerpid_after_caller_exit_caller(void)
{
	void *target;
	intcap_t buf = 0;

	target = child_wait_for_service(
	    COLOCATION_COGETCALLERPID_AFTER_CALLER_EXIT_SERVICE);

	/* The test process kills A before B replies. */
	if (cocall(target, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "cocall");

	errx(EX_SOFTWARE, "cocall returned");
}

static void
colocation_cogetcallerpid_after_caller_exit_child(void)
{
	if (coregister_wins(
	    COLOCATION_COGETCALLERPID_AFTER_CALLER_EXIT_SERVICE))
		cogetcallerpid_after_caller_exit_callee();	/* callee B */

	cogetcallerpid_after_caller_exit_caller();		/* caller A */
}

/*
 * Two colocated processes share the test process P's vmspace: B is the callee
 * and A is the caller, with kernel threads TA and TB.  P cocalls B first, to
 * give B a pointer to the fields that they share.  B's first cogetcallerpid()
 * sends B's code home, and P then kills A.
 *
 *	P>B
 *	P<B
 *	A>B		=> {TA->B, (A)}
 *	B@		=> {(A)}
 *	A is killed
 *
 * Property under test: once A has exited, B's cogetcallerpid() fails with
 * ESRCH.
 */
CHERIBSDTEST(colocation_cogetcallerpid_after_caller_exit,
    "Check that a callee's cogetcallerpid() fails with ESRCH once its caller "
    "has exited",
    .ct_child_func = colocation_cogetcallerpid_after_caller_exit_child)
{
	struct cogetcallerpid_after_caller_exit_shared shared = {
		.pid_before_exit = 0,
		.error_after_exit = -1,
		.caller_reaped = false,
	};
	struct cogetcallerpid_after_caller_exit_shared *sharedp;
	void *target;
	intcap_t buf = 0;
	pid_t callee, caller, waited;
	int status;

	callee = fork();
	if (callee == -1)
		cheribsdtest_failure_err("fork");

	if (callee == 0)
		cheribsdtest_coexec_child();

	target = wait_for_service(
	    COLOCATION_COGETCALLERPID_AFTER_CALLER_EXIT_SERVICE, callee);

	sharedp = &shared;
	cocall_or_fail(target, &sharedp, sizeof(sharedp), &buf, sizeof(buf));

	caller = fork();
	if (caller == -1)
		cheribsdtest_failure_err("fork");

	if (caller == 0)
		cheribsdtest_coexec_child();

	/* B stores its first result only once its code is home on TB. */
	while (atomic_load(&shared.pid_before_exit) == 0) {
		waited = waitpid(caller, &status, WNOHANG);
		if (waited == -1)
			cheribsdtest_failure_err("waitpid");

		if (waited != 0)
			cheribsdtest_failure_errx(
			    "caller ended early: status 0x%x", status);

		usleep(1000);
	}

	/* B is serving A's cocall, so an ESRCH below comes from A's exit. */
	CHERIBSDTEST_VERIFY2(shared.pid_before_exit == caller,
	    "cogetcallerpid() returned %d while the caller lived, expected %d",
	    shared.pid_before_exit, caller);

	if (kill(caller, SIGKILL) != 0)
		cheribsdtest_failure_err("kill");

	if (waitpid(caller, NULL, 0) != caller)
		cheribsdtest_failure_err("waitpid");

	atomic_store(&shared.caller_reaped, true);

	while (atomic_load(&shared.error_after_exit) == -1)
		usleep(1000);

	CHERIBSDTEST_VERIFY2(shared.error_after_exit == ESRCH,
	    "cogetcallerpid() after the caller exited gave error %d, expected "
	    "ESRCH (%d)", shared.error_after_exit, ESRCH);

	cheribsdtest_success();
}

#define	COLOCATION_CALLEE_STACK_GROWTH_SERVICE "colocation_callee_stack_growth"

/* More than the 128 KiB of a stack that the kernel maps at first. */
#define	CALLEE_STACK_GROWTH_SIZE	(512 * 1024)

struct callee_stack_growth_shared {
	atomic_bool	grown;
	atomic_bool	caller_exited;
	atomic_bool	checked;
};

/* Never returns, so that its frame stays in use. */
static void __dead2 __noinline
callee_stack_growth_use_stack(struct callee_stack_growth_shared *shared)
{
	volatile char data[CALLEE_STACK_GROWTH_SIZE];
	size_t i;

	/* No syscall until the loop ends, as it would send this code home. */
	for (i = 0; i < sizeof(data); i += PAGE_SIZE)
		data[i] = 1;

	/*
	 * Any syscall would do.  It sends this code home, so that the test
	 * process kills a caller whose thread no longer runs this code.
	 */
	(void)getpid();
	atomic_store(&shared->grown, true);

	while (!atomic_load(&shared->caller_exited))
		usleep(1000);

	/* A read of a page that the kernel has unmapped kills this process. */
	for (i = 0; i < sizeof(data); i += PAGE_SIZE)
		(void)data[i];
	atomic_store(&shared->checked, true);

	for (;;)
		pause();
}

static void __dead2
callee_stack_growth_callee(void)
{
	struct callee_stack_growth_shared *shared;
	intcap_t buf = 0;

	/* The test process's cocall delivers a pointer to the shared fields. */
	if (coaccept(NULL, &buf, sizeof(buf), &shared, sizeof(shared)) < 0)
		err(EX_OSERR, "coaccept");

	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	callee_stack_growth_use_stack(shared);
}

static void __dead2
callee_stack_growth_caller(void)
{
	void *target;
	intcap_t buf = 0;

	target = child_wait_for_service(COLOCATION_CALLEE_STACK_GROWTH_SERVICE);

	/* The test process kills A before B replies. */
	if (cocall(target, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "cocall");

	errx(EX_SOFTWARE, "cocall returned");
}

static void
colocation_callee_stack_growth_child(void)
{
	if (coregister_wins(COLOCATION_CALLEE_STACK_GROWTH_SERVICE))
		callee_stack_growth_callee();		/* callee B */

	callee_stack_growth_caller();			/* caller A */
}

/* Wait until the callee sets the flag.  Fail the test if a child ends first. */
static void
callee_stack_growth_wait_for(atomic_bool *flag, const char *when)
{
	pid_t waited;
	int status;

	while (!atomic_load(flag)) {
		/*
		 * WNOWAIT leaves the child a zombie; the atexit handler from
		 * wait_for_service() reaps B.
		 */
		waited = waitpid(-1, &status, WNOHANG | WNOWAIT);
		if (waited == -1)
			cheribsdtest_failure_err("waitpid");

		if (waited != 0)
			cheribsdtest_failure_errx(
			    "child %d ended %s the caller was killed: "
			    "status 0x%x",
			    waited, when, status);

		usleep(1000);
	}
}

/*
 * Two colocated processes share the test process P's vmspace: B is the callee
 * and A is the caller, with kernel threads TA and TB.  P cocalls B first, to
 * give B a pointer to the fields that they share.
 *
 *	P>B
 *	P<B
 *	A>B		=> {TA->B, (A)}
 *	B's stack grows
 *	B@		=> {(A)}
 *	A is killed
 *
 * Property under test: B can still use its whole stack.
 */
CHERIBSDTEST(colocation_callee_stack_growth,
    "Check that a callee keeps the stack memory that it first used on its "
    "caller's thread once the caller has exited",
    .ct_child_func = colocation_callee_stack_growth_child)
{
	struct callee_stack_growth_shared shared = { .grown = false };
	struct callee_stack_growth_shared *sharedp;
	void *target;
	intcap_t buf = 0;
	pid_t callee, caller;

	callee = fork();
	if (callee == -1)
		cheribsdtest_failure_err("fork");

	if (callee == 0)
		cheribsdtest_coexec_child();

	target = wait_for_service(COLOCATION_CALLEE_STACK_GROWTH_SERVICE,
	    callee);

	sharedp = &shared;
	cocall_or_fail(target, &sharedp, sizeof(sharedp), &buf, sizeof(buf));

	caller = fork();
	if (caller == -1)
		cheribsdtest_failure_err("fork");

	if (caller == 0)
		cheribsdtest_coexec_child();

	callee_stack_growth_wait_for(&shared.grown, "before");

	if (kill(caller, SIGKILL) != 0)
		cheribsdtest_failure_err("kill");

	if (waitpid(caller, NULL, 0) != caller)
		cheribsdtest_failure_err("waitpid");

	atomic_store(&shared.caller_exited, true);

	callee_stack_growth_wait_for(&shared.checked, "after");

	cheribsdtest_success();
}

#define	COLOCATION_FIRST_COACCEPT_SERVICE	"colocation_first_coaccept"

static void __dead2
first_coaccept_caller(void *target)
{
	intcap_t buf = 0;

	if (cosetup(COSETUP_COCALL) != 0)
		err(EX_OSERR, "cosetup_cocall");

	if (cosetup(COSETUP_COACCEPT) != 0)
		err(EX_OSERR, "cosetup_coaccept");

	if (coregister(COLOCATION_FIRST_COACCEPT_SERVICE, NULL) != 0)
		err(EX_OSERR, "coregister");

	if (cocall(target, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "cocall");

	/*
	 * No syscall comes between the cocall and the first coaccept() (unless
	 * COCALL_UTRACE is set in the environment), so A's code is still on TB
	 * when the switcher issues covacate(2).
	 */
	for (;;) {
		if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
			err(EX_OSERR, "coaccept");

		/* A's syscall while it serves P; the reply carries its pid. */
		buf = getpid();
	}
}

/* Ends a poll that would otherwise never end if A has exited. */
static void
first_coaccept_fail_if_caller_exited(pid_t caller)
{
	pid_t waited;
	int status;

	waited = waitpid(caller, &status, WNOHANG);
	if (waited == -1)
		cheribsdtest_failure_err("waitpid");

	if (waited != 0)
		cheribsdtest_failure_errx("caller exited: status 0x%x", status);
}

static void
colocation_first_coaccept_child(void)
{
	void *target;

	/*
	 * B registers its service before the test process forks A, so the
	 * lookup tells the two children apart.
	 */
	if (colookup(COLOCATION_PID_REPLY_SERVICE, &target) != 0)
		pid_reply_callee();		/* callee B */

	first_coaccept_caller(target);		/* caller A */
}

/*
 * Two colocated processes share the test process P's vmspace: B is the
 * callee, and A is a caller that starts to serve once B has replied.  Their
 * kernel threads are TA, TB, and TP.  A's first coaccept() finds no caller,
 * so the switcher issues covacate(2) on TB, and the kernel sends A's code
 * home as for any other syscall from a guest: the first A@ below.
 *
 *	A>B	=> {TA->B, (A)}
 *	B@
 *	A<B	=> {TB->A}
 *	A@
 *	P>A	=> {TP->A, (P)}
 *	A@	|= {TA->A}
 *	P<A
 *
 * Property under test: A's first coaccept(), made while A's code runs on
 * TB, completes, and a syscall that A makes while it serves P runs as A.
 */
CHERIBSDTEST(colocation_first_coaccept_while_hosted,
    "Check that a caller's first coaccept() can come while its code is "
    "hosted on its callee's thread, and that a syscall that the caller "
    "makes while it then serves a cocall runs as the caller",
    .ct_child_func = colocation_first_coaccept_child)
{
	void *target;
	intcap_t buf = 0;
	pid_t callee, caller;

	callee = fork();
	if (callee == -1)
		cheribsdtest_failure_err("fork");

	if (callee == 0)
		cheribsdtest_coexec_child();

	/* P never cocalls B, so B's target is unused. */
	(void)wait_for_service(COLOCATION_PID_REPLY_SERVICE, callee);

	caller = fork();
	if (caller == -1)
		cheribsdtest_failure_err("fork");

	if (caller == 0)
		cheribsdtest_coexec_child();

	while (colookup(COLOCATION_FIRST_COACCEPT_SERVICE, &target) != 0) {
		if (errno != ESRCH)
			cheribsdtest_failure_err("colookup");

		first_coaccept_fail_if_caller_exited(caller);
		usleep(1000);
	}

	/*
	 * A accepts cocalls as soon as its coaccept() starts, before A@ has
	 * sent its code home, so P cocalls A only once A@ is done.  TA first
	 * sleeps in covacate(2) at B@, and TB sleeps there again only after
	 * A@, so TA is checked first: both true in that order means that A@
	 * has happened.
	 */
	while (!is_asleep_in(caller, "covacate") ||
	    !is_asleep_in(callee, "covacate")) {
		first_coaccept_fail_if_caller_exited(caller);
		usleep(1000);
	}

	cocall_or_fail(target, &buf, sizeof(buf), &buf, sizeof(buf));

	CHERIBSDTEST_VERIFY2((pid_t)buf == caller,
	    "caller's syscall returned pid %d, expected %d", (pid_t)buf,
	    caller);

	if (kill(caller, SIGKILL) != 0)
		cheribsdtest_failure_err("kill");

	if (waitpid(caller, NULL, 0) != caller)
		cheribsdtest_failure_err("waitpid");

	cheribsdtest_success();
}

static const char *
skip_without_root(const struct cheri_test *ctp __unused)
{
	if (geteuid() != 0)
		return ("Needs root to set a fail point");

	return (NULL);
}

static void
set_fail_point(const char *name, const char *setting)
{
	if (sysctlbyname(name, NULL, NULL, setting, strlen(setting)) != 0)
		cheribsdtest_failure_err("sysctlbyname(%s)", name);
}

static void
hold_at_fail_point(const char *name, pid_t pid)
{
	char setting[64];

	/*
	 * The setting has no count (such as the "1*" in "1*pause"), because
	 * once a count reaches 0, the next thread to reach the fail point
	 * removes the setting without waking the paused thread.  Then when the
	 * fail point is later set to "off", fail(9) finds no setting to remove
	 * and so wakes nobody, leaving the paused thread asleep.
	 *
	 * Note that fail(9) accepts a "[pid N]" filter only after an argument,
	 * so pass "(0)", which pause ignores.
	 */
	snprintf(setting, sizeof(setting), "pause(0)[pid %d]", pid);
	set_fail_point(name, setting);
}

static bool
fail_point_is_armed(const char *name)
{
	char setting[128] = { 0 };
	size_t len;

	/* The kernel does not terminate the string. */
	len = sizeof(setting) - 1;

	/* Uses err(3), because a coexec child calls this function. */
	if (sysctlbyname(name, setting, &len, NULL, 0) != 0)
		err(EX_OSERR, "sysctlbyname(%s)", name);

	return (strcmp(setting, "off") != 0);
}

#define	HOME_NOT_YET_ASLEEP_FAIL_POINT					\
	"debug.fail_point.colocation_covacate_pre_sleep"

static void __dead2
home_not_yet_asleep_callee(void)
{
	/*
	 * The first coaccept(), in pid_reply_callee(), sends this thread into
	 * covacate(2) to wait for a caller.  Wait until the test process has
	 * armed the fail point, so that it holds this thread there.
	 */
	while (!fail_point_is_armed(HOME_NOT_YET_ASLEEP_FAIL_POINT))
		usleep(1000);

	pid_reply_callee();
}

/*
 * Ends the hold on TB once B's syscall has tried to send B's code home,
 * which leaves TA asleep in its retry (wait message "vacate").
 */
static void __dead2
home_not_yet_asleep_releaser(pid_t caller)
{
	while (!is_asleep_in(caller, "vacate"))
		usleep(1000);

	set_fail_point(HOME_NOT_YET_ASLEEP_FAIL_POINT, "off");
	_exit(0);
}

/*
 * B is the callee and the test process A is the caller, with kernel threads
 * TB and TA.  The fail point colocation_covacate_pre_sleep holds TB before
 * it goes to sleep, and A cocalls B during the hold.  Another child of A
 * ends the hold once B's syscall has tried to send B's code home to TB.
 *
 *	A>B	=> {TA->B, (A)}
 *	B@	|= {TB->B}
 *	A<B	=> {TB->A}
 *
 * Property under test: B's syscall runs, as B, even when it tries to send
 * B's code home before TB is asleep in covacate(2).
 */
CHERIBSDTEST(colocation_home_not_yet_asleep,
    "Check that a callee's syscall during a cocall runs, as the callee, even "
    "when the callee's own thread is not yet asleep in covacate(2)",
    .ct_child_func = home_not_yet_asleep_callee,
    .ct_check_skip = skip_without_root)
{
	void *target;
	intcap_t buf = 0;
	pid_t callee, releaser;
	int status;

	/*
	 * Clear a setting left by a run that died, which would let the callee
	 * start before the fail point is set for it.
	 */
	set_fail_point(HOME_NOT_YET_ASLEEP_FAIL_POINT, "off");

	callee = fork();
	if (callee == -1)
		cheribsdtest_failure_err("fork");

	if (callee == 0)
		cheribsdtest_coexec_child();	/* callee B */

	hold_at_fail_point(HOME_NOT_YET_ASLEEP_FAIL_POINT, callee);

	releaser = fork();
	if (releaser == -1)
		cheribsdtest_failure_err("fork");

	if (releaser == 0)
		home_not_yet_asleep_releaser(getppid());

	target = wait_for_service(COLOCATION_PID_REPLY_SERVICE, callee);

	/* "off" can wake TB only once TB is asleep in the fail point. */
	while (!is_asleep_in(callee, "failpt"))
		usleep(1000);

	/* This process is caller A. */
	cocall_or_fail(target, &buf, sizeof(buf), &buf, sizeof(buf));

	if (waitpid(releaser, &status, 0) != releaser)
		cheribsdtest_failure_err("waitpid");

	CHERIBSDTEST_VERIFY2(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "releaser status 0x%x", status);

	CHERIBSDTEST_VERIFY2((pid_t)buf == callee,
	    "callee's syscall returned pid %d, expected %d", (pid_t)buf,
	    callee);

	cheribsdtest_success();
}

#define	SIGNAL_AFTER_SWAP_FAIL_POINT					\
	"debug.fail_point.colocation_vacate_pre_wakeup"

static void
signal_after_swap_handler(int sig __unused)
{
}

static void __dead2
signal_after_swap_callee(void)
{
	struct sigaction sa;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = signal_after_swap_handler;

	/*
	 * Without SA_RESTART, so that the test fails if covacate(2) returns the
	 * error from its sleep.  With SA_RESTART, that error is ERESTART, so B's
	 * syscall still runs and the test passes.
	 */
	sa.sa_flags = 0;

	sigemptyset(&sa.sa_mask);
	if (sigaction(SIGUSR1, &sa, NULL) != 0)
		err(EX_OSERR, "sigaction");

	pid_reply_callee();
}

static void __dead2
signal_after_swap_sender(pid_t caller, pid_t callee)
{
	time_t deadline;

	/*
	 * Wait until TA is held at the fail point, which comes after the swap,
	 * so that the signal arrives between the swap and the wakeup.
	 */
	while (!is_asleep_in(caller, "failpt"))
		usleep(1000);

	if (kill(callee, SIGUSR1) != 0)
		err(EX_OSERR, "kill");

	/*
	 * Hold TA until the signal has woken TB and TB waits to take back
	 * switcher_lock (wait message "switchersx").  Only the lock then
	 * stops B from replying before TA records that B's code is home.
	 *
	 * If TB never waits for the lock, end the hold after 5 seconds, which
	 * is ample time for B to reply.  The hold must end before the
	 * harness's timeout, because a thread held at a fail point cannot be
	 * killed.
	 */
	deadline = time(NULL) + 5;
	while (!is_asleep_in(callee, "switchersx") && time(NULL) < deadline)
		usleep(1000);

	set_fail_point(SIGNAL_AFTER_SWAP_FAIL_POINT, "off");
	_exit(0);
}

/*
 * B is the callee and the test process A is the caller, with kernel threads
 * TB and TA.  When B's code on TA makes a syscall, the vacate swaps trapframes
 * with TB, and the fail point colocation_vacate_pre_wakeup then holds TA
 * before TA records that B's code is home and wakes TB.  Another child of A
 * sends SIGUSR1 to B during the hold, and then releases TA once TB waits for
 * switcher_lock.
 *
 *	A>B	=> {TA->B, (A)}
 *	B@	|= {TB->B}	SIGUSR1 to B between the swap and the wakeup
 *	A<B	=> {TB->A}
 *	A@	|= {TA->A}
 *
 * Property under test: B's syscall still runs, as B, when a signal ends TB's
 * sleep between the trapframe swap and the wakeup, and A's next syscall then
 * runs as A.
 */
CHERIBSDTEST(colocation_signal_after_swap,
    "Check that a callee's syscall still runs when a signal to the callee "
    "arrives while the callee's code is being sent home, and that the "
    "caller's next syscall then runs as the caller",
    .ct_child_func = signal_after_swap_callee,
    .ct_check_skip = skip_without_root)
{
	void *target;
	intcap_t buf = 0;
	pid_t callee, sender;
	int status;

	/* Wake a thread holding switcher_lock from a previous run that died. */
	set_fail_point(SIGNAL_AFTER_SWAP_FAIL_POINT, "off");

	hold_at_fail_point(SIGNAL_AFTER_SWAP_FAIL_POINT, getpid());

	callee = fork();
	if (callee == -1)
		cheribsdtest_failure_err("fork");

	if (callee == 0)
		cheribsdtest_coexec_child();	/* callee B */

	sender = fork();
	if (sender == -1)
		cheribsdtest_failure_err("fork");

	if (sender == 0)
		signal_after_swap_sender(getppid(), callee);

	target = wait_for_service(COLOCATION_PID_REPLY_SERVICE, callee);

	/* This process is caller A. */
	cocall_or_fail(target, &buf, sizeof(buf), &buf, sizeof(buf));

	/*
	 * A's first syscall after the reply, while hosted on TB.  It succeeds
	 * only as A, the sender's parent.
	 */
	if (waitpid(sender, &status, 0) != sender)
		cheribsdtest_failure_err("waitpid");

	CHERIBSDTEST_VERIFY2(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "sender status 0x%x", status);

	CHERIBSDTEST_VERIFY2((pid_t)buf == callee,
	    "callee's syscall returned pid %d, expected %d", (pid_t)buf,
	    callee);

	cheribsdtest_success();
}

/*
 * Returns true if a register in the signal frame uc holds an unsealed
 * capability to the thread's SCB.
 */
static bool
signal_frame_holds_scb(const ucontext_t *uc)
{
	const uintcap_t *regs;
	const void *cap;
	void *code;
	void *scbcap;
	ptraddr_t scb_base, scb_top;
	size_t i;

	/* The thread already has an SCB, so this call returns it. */
	if (_cosetup(COSETUP_COACCEPT, &code, &scbcap) != 0)
		_exit(EX_OSERR);

	scb_base = cheri_getbase(scbcap);
	scb_top = cheri_gettop(scbcap);

	regs = (const uintcap_t *)&uc->uc_mcontext.mc_capregs;
	for (i = 0; i < sizeof(struct capregs) / sizeof(*regs); i++) {
		cap = (const void *)regs[i];
		if (cheri_gettag(cap) && !cheri_getsealed(cap) &&
		    cheri_getbase(cap) < scb_top &&
		    cheri_gettop(cap) > scb_base)
			return (true);
	}
	return (false);
}

static void
signal_frame_handler(int sig __unused, siginfo_t *info __unused, void *arg)
{

	_exit(signal_frame_holds_scb(arg) ? EX_SOFTWARE : 0);
}

static void __dead2
signal_in_coaccept_callee(void)
{
	struct sigaction sa;

	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = signal_frame_handler;
	sa.sa_flags = SA_SIGINFO;
	sigemptyset(&sa.sa_mask);
	if (sigaction(SIGUSR1, &sa, NULL) != 0)
		err(EX_OSERR, "sigaction");

	pid_reply_callee();
}

CHERIBSDTEST(colocation_signal_in_coaccept,
    "Check that the signal frame of a callee waiting in coaccept() holds no "
    "unsealed capability to its SCB",
    .ct_child_func = signal_in_coaccept_callee)
{
	pid_t callee;
	int status;

	callee = fork();
	if (callee == -1)
		cheribsdtest_failure_err("fork");

	if (callee == 0)
		cheribsdtest_coexec_child();

	(void)wait_for_service(COLOCATION_PID_REPLY_SERVICE, callee);

	/*
	 * Wait until the callee sleeps in covacate(2), so that the signal frame
	 * holds the registers of that call.  Before then, the callee's own code
	 * has no unsealed capability to its SCB, and the switcher keeps one in
	 * a register until just before the call.
	 */
	while (!is_asleep_in(callee, "covacate"))
		usleep(1000);

	if (kill(callee, SIGUSR1) != 0)
		cheribsdtest_failure_err("kill");

	/*
	 * WNOWAIT leaves the callee a zombie, so its pid cannot be reused
	 * before the atexit handler from wait_for_service() sends it SIGKILL.
	 */
	if (waitpid(callee, &status, WNOWAIT) != callee)
		cheribsdtest_failure_err("waitpid");

	CHERIBSDTEST_VERIFY2(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "callee status 0x%x", status);

	cheribsdtest_success();
}

#define	COLOCATION_DEEPER_COACCEPT_SERVICE	"colocation_deeper_coaccept"

/*
 * Large enough that a signal frame pushed anywhere in the callee's waiting
 * frame lands on it.
 */
#define	DEEPER_COACCEPT_CANARY_SIZE	16384
#define	DEEPER_COACCEPT_CANARY_BYTE	0xa5

struct deeper_coaccept_reply {
	atomic_bool	*handled;
	bool		 canary_intact;
};

static atomic_bool deeper_coaccept_handled;

static void
deeper_coaccept_handler(int sig __unused)
{

	atomic_store(&deeper_coaccept_handled, true);
}

/*
 * Waits in coaccept() with a canary on the stack, and replies to each cocall
 * with whether the canary is intact.
 */
static void __dead2 __noinline
deeper_coaccept_wait(void)
{
	volatile char canary[DEEPER_COACCEPT_CANARY_SIZE];
	struct deeper_coaccept_reply reply;
	intcap_t buf = 0;
	size_t i;

	for (i = 0; i < sizeof(canary); i++)
		canary[i] = DEEPER_COACCEPT_CANARY_BYTE;

	/* A signal frame can land on reply too, so fill it in each time. */
	for (;;) {
		reply.handled = &deeper_coaccept_handled;
		reply.canary_intact = true;
		for (i = 0; i < sizeof(canary); i++) {
			if (canary[i] != DEEPER_COACCEPT_CANARY_BYTE)
				reply.canary_intact = false;
		}

		if (coaccept(NULL, &reply, sizeof(reply), &buf,
		    sizeof(buf)) < 0)
			err(EX_OSERR, "coaccept");
	}
}

static void __dead2
deeper_coaccept_callee(void)
{
	intcap_t buf = 0;

	if (signal(SIGUSR1, deeper_coaccept_handler) == SIG_ERR)
		err(EX_OSERR, "signal");

	if (cosetup(COSETUP_COACCEPT) != 0)
		err(EX_OSERR, "cosetup");

	if (coregister(COLOCATION_DEEPER_COACCEPT_SERVICE, NULL) != 0)
		err(EX_OSERR, "coregister");

	/*
	 * The thread sleeps in covacate(2) only in this first coaccept().  The
	 * later ones wait in the switcher, from a deeper frame.
	 */
	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	deeper_coaccept_wait();
}

/*
 * A signal to an idle callee runs its handler on the callee's own thread,
 * which sleeps in covacate(2) from the callee's first coaccept().  The
 * callee's code now waits in a later coaccept(), from a deeper frame.
 *
 * Property under test: the handler's stack lies below the frame of the
 * coaccept() in which the callee's code waits, so the handler leaves that
 * frame intact.
 */
CHERIBSDTEST(colocation_signal_after_deeper_coaccept,
    "Check that a signal handler of a callee waiting in coaccept() leaves "
    "the callee's stack intact when the callee's first coaccept() was in a "
    "shallower frame",
    .ct_child_func = deeper_coaccept_callee)
{
	struct deeper_coaccept_reply reply;
	intcap_t buf = 0;
	void *target;
	pid_t callee;

	callee = fork();
	if (callee == -1)
		cheribsdtest_failure_err("fork");

	if (callee == 0)
		cheribsdtest_coexec_child();

	target = wait_for_service(COLOCATION_DEEPER_COACCEPT_SERVICE, callee);

	/* This cocall moves the callee's code into the deeper frame. */
	cocall_or_fail(target, &buf, sizeof(buf), &reply, sizeof(reply));

	while (!is_asleep_in(callee, "covacate"))
		usleep(1000);

	if (kill(callee, SIGUSR1) != 0)
		cheribsdtest_failure_err("kill");

	while (!atomic_load(reply.handled))
		usleep(1000);

	/* Wait until the handler has returned. */
	while (!is_asleep_in(callee, "covacate"))
		usleep(1000);

	cocall_or_fail(target, &buf, sizeof(buf), &reply, sizeof(reply));

	CHERIBSDTEST_VERIFY2(reply.canary_intact,
	    "the handler overwrote the callee's waiting frame");

	cheribsdtest_success();
}

#define	COLOCATION_HANDLER_ROUNDING_MODE_SERVICE			\
	"colocation_handler_rounding_mode"

struct handler_rounding_mode_result {
	atomic_bool	done;
	int		in_handler;
	int		after_siglongjmp;
};

static struct handler_rounding_mode_result handler_rounding_mode_result;
static sigjmp_buf handler_rounding_mode_env;

static void
handler_rounding_mode_handler(int sig __unused)
{

	handler_rounding_mode_result.in_handler = fegetround();
	siglongjmp(handler_rounding_mode_env, 1);
}

static void __dead2
handler_rounding_mode_callee(void)
{
	struct handler_rounding_mode_result *resultp;
	intcap_t buf = 0;

	if (signal(SIGUSR1, handler_rounding_mode_handler) == SIG_ERR)
		err(EX_OSERR, "signal");

	if (cosetup(COSETUP_COACCEPT) != 0)
		err(EX_OSERR, "cosetup");

	if (coregister(COLOCATION_HANDLER_ROUNDING_MODE_SERVICE, NULL) != 0)
		err(EX_OSERR, "coregister");

	/*
	 * sigsetjmp() makes a system call, so it comes before the first
	 * coaccept().  A system call after that would give the callee's thread
	 * the mode set below.
	 */
	if (sigsetjmp(handler_rounding_mode_env, 1) != 0) {
		handler_rounding_mode_result.after_siglongjmp = fegetround();
		atomic_store(&handler_rounding_mode_result.done, true);
		for (;;)
			pause();
	}

	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	if (fesetround(FE_DOWNWARD) != 0)
		errx(EX_SOFTWARE, "fesetround");

	resultp = &handler_rounding_mode_result;
	if (coaccept(NULL, &resultp, sizeof(resultp), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	errx(EX_SOFTWARE, "second coaccept returned");
}

CHERIBSDTEST(colocation_handler_rounding_mode,
    "Check that a signal handler of a callee waiting in coaccept() has the "
    "callee's rounding mode, and that the callee keeps that mode when the "
    "handler leaves with siglongjmp(3)",
    .ct_child_func = handler_rounding_mode_callee)
{
	struct handler_rounding_mode_result *result;
	void *target;
	intcap_t buf = 0;
	time_t deadline;
	pid_t callee;

	callee = fork();
	if (callee == -1)
		cheribsdtest_failure_err("fork");

	if (callee == 0)
		cheribsdtest_coexec_child();

	target = wait_for_service(COLOCATION_HANDLER_ROUNDING_MODE_SERVICE,
	    callee);

	cocall_or_fail(target, &buf, sizeof(buf), &result, sizeof(result));

	if (kill(callee, SIGUSR1) != 0)
		cheribsdtest_failure_err("kill");

	deadline = time(NULL) + 5;
	while (!atomic_load(&result->done)) {
		if (time(NULL) >= deadline)
			cheribsdtest_failure_errx("the callee's handler did "
			    "not finish within 5 seconds");
		usleep(1000);
	}

	CHERIBSDTEST_VERIFY2(result->in_handler == FE_DOWNWARD,
	    "the rounding mode in the handler is %#x, expected %#x",
	    result->in_handler, FE_DOWNWARD);
	CHERIBSDTEST_VERIFY2(result->after_siglongjmp == FE_DOWNWARD,
	    "the rounding mode after siglongjmp() is %#x, expected %#x",
	    result->after_siglongjmp, FE_DOWNWARD);

	cheribsdtest_success();
}

#if defined(__aarch64__)
#define	COLOCATION_SWITCHER_JUMP_SERVICE	"colocation_switcher_jump"

#define	SWITCHER_JUMP_WAIT_SEC	5

static void *
switcher_entry(void)
{
	void *code, *scbcap;

	if (_cosetup(COSETUP_COACCEPT, &code, &scbcap) != 0)
		err(EX_OSERR, "_cosetup");

	return (code);
}

/*
 * Runs as callee B, which jumps to target while it serves a cocall, or as B's
 * caller A.
 */
static void __dead2
switcher_jump_child(void *target)
{
	intcap_t buf = 0;
	void *callee;

	if (coregister_wins(COLOCATION_SWITCHER_JUMP_SERVICE)) {
		/* This process is callee B. */
		if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
			err(EX_OSERR, "coaccept");

		/*
		 * B has made no syscall since A's cocall, so its code is still
		 * on TA and faults there.
		 */
		__asm__ __volatile__ ("br %0" : : "C" (target));
		__unreachable();
	}

	callee = child_wait_for_service(COLOCATION_SWITCHER_JUMP_SERVICE);

	/* The result does not matter, because B does not reply. */
	(void)cocall(callee, &buf, sizeof(buf), &buf, sizeof(buf));

	/* The test process kills A. */
	for (;;)
		pause();
}

/*
 *	A>B	=> {TA->B, (A)}
 *	B jumps to the switcher and faults
 *
 * Property under test: the fault ends B, and A lives on.
 */
static void
switcher_jump_test(void)
{
	time_t deadline;
	pid_t callee, caller, callee_waited, caller_waited;
	int callee_status, caller_status;

	callee = fork();
	if (callee == -1)
		cheribsdtest_failure_err("fork");

	if (callee == 0)
		cheribsdtest_coexec_child();

	(void)wait_for_service(COLOCATION_SWITCHER_JUMP_SERVICE, callee);

	caller = fork();
	if (caller == -1)
		cheribsdtest_failure_err("fork");

	if (caller == 0)
		cheribsdtest_coexec_child();

	/*
	 * WNOWAIT leaves the callee a zombie, so its pid cannot be reused
	 * before the atexit handler from wait_for_service() sends it SIGKILL.
	 */
	deadline = time(NULL) + SWITCHER_JUMP_WAIT_SEC;
	do {
		usleep(1000);

		callee_waited = waitpid(callee, &callee_status,
		    WNOHANG | WNOWAIT);
		if (callee_waited == -1)
			cheribsdtest_failure_err("waitpid");

		caller_waited = waitpid(caller, &caller_status, WNOHANG);
		if (caller_waited == -1)
			cheribsdtest_failure_err("waitpid");
	} while (callee_waited == 0 && caller_waited == 0 &&
	    time(NULL) < deadline);

	CHERIBSDTEST_VERIFY2(caller_waited == 0,
	    "the callee's jump ended the caller: caller status 0x%x",
	    caller_status);

	CHERIBSDTEST_VERIFY2(callee_waited == callee,
	    "neither process ended within %d seconds", SWITCHER_JUMP_WAIT_SEC);

	CHERIBSDTEST_VERIFY2(WIFSIGNALED(callee_status) &&
	    WTERMSIG(callee_status) == SIGPROT,
	    "callee status 0x%x, expected SIGPROT", callee_status);

	if (kill(caller, SIGKILL) != 0)
		cheribsdtest_failure_err("kill");

	if (waitpid(caller, NULL, 0) != caller)
		cheribsdtest_failure_err("waitpid");

	cheribsdtest_success();
}

static void
switcher_jump_untagged_child(void)
{

	/* A jump to C64 code needs bit 0 of the address set. */
	switcher_jump_child((void *)(uintptr_t)
	    (cheri_getaddress(switcher_entry()) | 1));
}

CHERIBSDTEST(colocation_switcher_jump_untagged,
    "Check that a hosted callee that jumps to the switcher's address through "
    "an untagged capability gets the signal itself, and that its caller lives "
    "on",
    .ct_child_func = switcher_jump_untagged_child)
{
	switcher_jump_test();
}

/*
 * A page this close to the switcher gives a capability that stays valid when
 * its address is moved to the switcher, outside its bounds.
 */
#define	SWITCHER_JUMP_NEARBY_PAGES	12

static void
switcher_jump_out_of_bounds_child(void)
{
	void *page, *target;
	ptraddr_t switcher;
	int i;

	switcher = cheri_getaddress(switcher_entry());

	for (i = 1; i <= SWITCHER_JUMP_NEARBY_PAGES; i++) {
		page = mmap((void *)(uintptr_t)(rounddown2(switcher,
		    PAGE_SIZE) - i * PAGE_SIZE), PAGE_SIZE,
		    PROT_READ | PROT_EXEC, MAP_ANON | MAP_PRIVATE, -1, 0);
		if (page == MAP_FAILED)
			err(EX_OSERR, "mmap");

		target = cheri_setaddress(page, switcher | 1);
		if (cheri_gettag(target))
			switcher_jump_child(target);
	}

	errx(EX_SOFTWARE, "no page near the switcher");
}

CHERIBSDTEST(colocation_switcher_jump_out_of_bounds,
    "Check that a hosted callee that jumps to the switcher's address through a "
    "valid capability whose bounds exclude it gets the signal itself, and that "
    "its caller lives on",
    .ct_child_func = switcher_jump_out_of_bounds_child)
{
	switcher_jump_test();
}

static void
switcher_jump_sealed_child(void)
{

	switcher_jump_child(switcher_entry());
}

CHERIBSDTEST(colocation_switcher_jump_sealed,
    "Check that a hosted callee that jumps to the switcher through the sealed "
    "capability from cosetup(2) gets the signal itself, and that its caller "
    "lives on",
    .ct_child_func = switcher_jump_sealed_child)
{
	switcher_jump_test();
}
#endif /* __aarch64__ */

#define	COLOCATION_SIGNAL_WHILE_SERVING_SERVICE				\
	"colocation_signal_while_serving"

/*
 * How long the test process gives a kernel that runs B's handler during A's
 * cocall to do so.
 */
#define	SIGNAL_WHILE_SERVING_HOLD_USEC	100000

/* How long the test process waits for B's handler once B has replied. */
#define	SIGNAL_WHILE_SERVING_WAIT_SEC	5

static volatile sig_atomic_t signal_while_serving_busy;

static void
signal_while_serving_handler(int sig __unused)
{

	_exit(signal_while_serving_busy ? EX_SOFTWARE : 0);
}

static void __dead2
signal_while_serving_callee(void)
{
	volatile int *flag;
	intcap_t flagp;
	intcap_t buf = 0;

	if (signal(SIGUSR1, signal_while_serving_handler) == SIG_ERR)
		err(EX_OSERR, "signal");

	/* The test process's cocall carries a pointer to its flag. */
	if (coaccept(NULL, &buf, sizeof(buf), &flagp, sizeof(flagp)) < 0)
		err(EX_OSERR, "coaccept");
	flag = (volatile int *)flagp;

	/* This coaccept() returns A's cocall, on A's thread. */
	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	/*
	 * Serve A's cocall without a syscall, which would send B's code home,
	 * until the test process has sent B its signal.
	 */
	signal_while_serving_busy = 1;
	*flag = 1;
	while (*flag == 1)
		;
	signal_while_serving_busy = 0;

	/* B's handler ends B while B waits here for its next cocall. */
	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	errx(EX_SOFTWARE, "coaccept returned");
}

static void __dead2
signal_while_serving_caller(void)
{
	intcap_t buf = 0;
	void *target;

	target = child_wait_for_service(
	    COLOCATION_SIGNAL_WHILE_SERVING_SERVICE);

	if (cocall(target, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "cocall");

	_exit(0);
}

static void
colocation_signal_while_serving_child(void)
{
	if (coregister_wins(COLOCATION_SIGNAL_WHILE_SERVING_SERVICE))
		signal_while_serving_callee();	/* callee B */

	signal_while_serving_caller();		/* caller A */
}

/*
 * Two colocated processes share the test process P's vmspace: B is the callee
 * and A is the caller, with kernel threads TA and TB.  P cocalls B first, to
 * give B a pointer to P's flag.  B's code serves A's cocall on TA, while TB
 * waits in covacate(2) with no code on it.  P sends B SIGUSR1, which B
 * catches, and then sets the flag, and B replies to A without a syscall.
 *
 *	P>B
 *	P<B
 *	A>B	=> {TA->B, (A)}	SIGUSR1 to B
 *	A<B	=> {}
 *
 * Property under test: B's handler does not run while B's code serves A's
 * cocall, and runs once B has replied.
 */
CHERIBSDTEST(colocation_signal_while_serving,
    "Check that a caught signal to a callee waits while the callee's code "
    "serves a cocall on another thread, and reaches its handler once the "
    "callee has replied",
    .ct_child_func = colocation_signal_while_serving_child)
{
	volatile int flag = 0;
	time_t deadline;
	void *target;
	intcap_t buf;
	pid_t callee, caller, waited;
	int status;

	callee = fork();
	if (callee == -1)
		cheribsdtest_failure_err("fork");

	if (callee == 0)
		cheribsdtest_coexec_child();

	target = wait_for_service(COLOCATION_SIGNAL_WHILE_SERVING_SERVICE,
	    callee);

	buf = (intcap_t)&flag;
	cocall_or_fail(target, &buf, sizeof(buf), &buf, sizeof(buf));

	caller = fork();
	if (caller == -1)
		cheribsdtest_failure_err("fork");

	if (caller == 0)
		cheribsdtest_coexec_child();

	while (flag == 0)
		usleep(1000);

	if (kill(callee, SIGUSR1) != 0)
		cheribsdtest_failure_err("kill");

	usleep(SIGNAL_WHILE_SERVING_HOLD_USEC);
	waited = waitpid(callee, &status, WNOHANG | WNOWAIT);

	/* Let B's code reply in any case, so that it leaves TA. */
	flag = 2;

	if (waited == -1)
		cheribsdtest_failure_err("waitpid");

	CHERIBSDTEST_VERIFY2(waited == 0,
	    "the callee's handler ran during the cocall: callee status 0x%x",
	    status);

	if (waitpid(caller, &status, 0) != caller)
		cheribsdtest_failure_err("waitpid");

	CHERIBSDTEST_VERIFY2(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "caller status 0x%x", status);

	/*
	 * WNOWAIT leaves the callee a zombie, so its pid cannot be reused
	 * before the atexit handler from wait_for_service() sends it SIGKILL.
	 */
	deadline = time(NULL) + SIGNAL_WHILE_SERVING_WAIT_SEC;
	while ((waited = waitpid(callee, &status, WNOHANG | WNOWAIT)) == 0 &&
	    time(NULL) < deadline)
		usleep(1000);
	if (waited == -1)
		cheribsdtest_failure_err("waitpid");

	CHERIBSDTEST_VERIFY2(waited == callee,
	    "the callee's handler did not run within %d seconds of its reply",
	    SIGNAL_WHILE_SERVING_WAIT_SEC);

	CHERIBSDTEST_VERIFY2(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "callee status 0x%x", status);

	cheribsdtest_success();
}

/* Returns once process pid has sig pending, or once it has exited. */
static void
wait_for_pending_signal(pid_t pid, int sig)
{
	struct kinfo_proc kp;

	for (;;) {
		kp = kinfo_proc_of(pid);
		if (sigismember(&kp.ki_siglist, sig) || kp.ki_stat == SZOMB)
			return;

		usleep(1000);
	}
}

/*
 * The user CPU time after which A receives SIGVTALRM.  It is several clock
 * ticks, and A's code before its cocall runs for a tiny part of one, so the
 * signal comes while A's cocall spins in the switcher.
 *
 * XXX: a caller that sleeps while it waits for a busy callee uses no user CPU
 * time, so this timer would then never fire.  The alternative, ITIMER_REAL,
 * works for a caller that sleeps, but can also fire before the cocall starts.
 * So can this timer, rarely, if several clock ticks arrive at once.
 * colocation_signal_in_cocall then passes without a cocall that waits.
 */
#define	BUSY_CALLEE_TIMER_USEC	10000

/*
 * Accepts the test process's cocall, which carries A's pid, and returns that
 * pid.  B holds this cocall, and with it B's lock, until B next calls
 * coaccept(), so a cocall from A waits until then.
 */
static pid_t
busy_callee_accept(void)
{
	intcap_t buf = 0;

	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	return ((pid_t)buf);
}

/* Replies to the test process, and then to every cocall from A. */
static void __dead2
busy_callee_serve(void)
{
	intcap_t buf = 0;

	for (;;) {
		if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
			err(EX_OSERR, "coaccept");
	}
}

/* Returns A's target for B, once B holds the test process's cocall. */
static void *
busy_callee_target(const char *service)
{
	void *target;

	target = child_wait_for_service(service);

	/*
	 * B's first syscall while it holds the test process's cocall leaves
	 * the test process's thread asleep in covacate(2).
	 */
	while (!is_asleep_in(getppid(), "covacate"))
		usleep(1000);

	return (target);
}

static int
busy_callee_cocall(void *target, void (*handler)(int, siginfo_t *, void *),
    int sa_flags)
{
	struct itimerval timer;
	struct sigaction sa;
	intcap_t buf = 0;

	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = handler;
	sa.sa_flags = SA_SIGINFO | sa_flags;
	sigemptyset(&sa.sa_mask);
	if (sigaction(SIGVTALRM, &sa, NULL) != 0)
		err(EX_OSERR, "sigaction");

	memset(&timer, 0, sizeof(timer));
	timer.it_value.tv_usec = BUSY_CALLEE_TIMER_USEC;
	if (setitimer(ITIMER_VIRTUAL, &timer, NULL) != 0)
		err(EX_OSERR, "setitimer");

	return (cocall(target, &buf, sizeof(buf), &buf, sizeof(buf)));
}

/*
 * Starts B and A, and cocalls B with A's pid, which keeps B busy until B
 * replies.  Fails the test unless A then exits with status 0.
 */
static void
busy_callee_run(const char *service)
{
	void *target;
	intcap_t buf;
	pid_t callee, caller;
	int status;

	callee = fork();
	if (callee == -1)
		cheribsdtest_failure_err("fork");

	if (callee == 0)
		cheribsdtest_coexec_child();

	target = wait_for_service(service, callee);

	caller = fork();
	if (caller == -1)
		cheribsdtest_failure_err("fork");

	if (caller == 0)
		cheribsdtest_coexec_child();

	buf = caller;
	cocall_or_fail(target, &buf, sizeof(buf), &buf, sizeof(buf));

	if (waitpid(caller, &status, 0) != caller)
		cheribsdtest_failure_err("waitpid");

	CHERIBSDTEST_VERIFY2(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "caller status 0x%x", status);
}

#define	COLOCATION_SIGNAL_IN_COCALL_SERVICE	"colocation_signal_in_cocall"

static void __dead2
signal_in_cocall_callee(void)
{
	/*
	 * Stay busy until A's signal has come.  A's handler may not run while
	 * A's cocall waits, so do not wait for the handler.
	 */
	wait_for_pending_signal(busy_callee_accept(), SIGVTALRM);
	busy_callee_serve();
}

static void __dead2
signal_in_cocall_caller(void)
{
	void *target;

	target = busy_callee_target(COLOCATION_SIGNAL_IN_COCALL_SERVICE);

	if (busy_callee_cocall(target, signal_frame_handler, 0) != 0)
		err(EX_OSERR, "cocall");

	/* If the handler has not run yet, it runs here, and ends A. */
	for (;;)
		pause();
}

static void
colocation_signal_in_cocall_child(void)
{
	if (coregister_wins(COLOCATION_SIGNAL_IN_COCALL_SERVICE))
		signal_in_cocall_callee();	/* callee B */

	signal_in_cocall_caller();		/* caller A */
}

/*
 * Two colocated processes share the test process P's vmspace: B is the callee
 * and A is the caller.  P cocalls B first, and B holds P's cocall until A has a
 * signal.  Meanwhile, A cocalls B, and the cocall waits for B's lock, which is
 * when A's timer sends the signal.
 *
 * Property under test: whenever A's handler runs, its signal frame holds no
 * unsealed capability to A's SCB.
 */
CHERIBSDTEST(colocation_signal_in_cocall,
    "Check that the signal frame of a caller whose cocall waits for a busy "
    "callee holds no unsealed capability to its SCB",
    .ct_child_func = colocation_signal_in_cocall_child)
{
	busy_callee_run(COLOCATION_SIGNAL_IN_COCALL_SERVICE);
	cheribsdtest_success();
}

#define	COLOCATION_SIGNAL_INTERRUPTS_COCALL_SERVICE			\
	"colocation_signal_interrupts_cocall"

/* How long B holds the test process's cocall while A's handlers do not run. */
#define	SIGNAL_INTERRUPTS_COCALL_WAIT_SEC	5

static volatile sig_atomic_t signal_interrupts_cocall_handled;

static void __dead2
signal_interrupts_cocall_callee(void)
{
	struct kinfo_proc kp;
	time_t deadline;
	pid_t caller;

	/*
	 * Stay busy until A's handler has run in both of A's cocalls, so that
	 * each cocall waits until then.
	 */
	caller = busy_callee_accept();
	deadline = time(NULL) + SIGNAL_INTERRUPTS_COCALL_WAIT_SEC;
	while (time(NULL) < deadline) {
		kp = kinfo_proc_of(caller);
		if (kp.ki_rusage.ru_nsignals >= 2 || kp.ki_stat == SZOMB)
			break;

		usleep(1000);
	}

	busy_callee_serve();
}

static void
signal_interrupts_cocall_handler(int sig __unused, siginfo_t *info __unused,
    void *arg __unused)
{

	signal_interrupts_cocall_handled++;
}

static void __dead2
signal_interrupts_cocall_caller(void)
{
	void *target;

	target = busy_callee_target(
	    COLOCATION_SIGNAL_INTERRUPTS_COCALL_SERVICE);

	if (busy_callee_cocall(target, signal_interrupts_cocall_handler,
	    0) != -1 || errno != EINTR)
		errx(EX_SOFTWARE,
		    "the cocall without SA_RESTART did not fail with EINTR");

	if (busy_callee_cocall(target, signal_interrupts_cocall_handler,
	    SA_RESTART) != 0)
		err(EX_SOFTWARE, "the cocall with SA_RESTART failed");

	if (signal_interrupts_cocall_handled != 2)
		errx(EX_SOFTWARE, "the cocall with SA_RESTART returned "
		    "before its handler ran");

	_exit(0);
}

static void
colocation_signal_interrupts_cocall_child(void)
{
	if (coregister_wins(COLOCATION_SIGNAL_INTERRUPTS_COCALL_SERVICE))
		signal_interrupts_cocall_callee();	/* callee B */

	signal_interrupts_cocall_caller();		/* caller A */
}

/*
 * As in colocation_signal_in_cocall, A's timer sends A a signal while A's
 * cocall waits for B's lock.  Here A cocalls B twice, and B holds P's cocall
 * until A's handler has run twice.  A installs its handler without SA_RESTART
 * for the first cocall, and with SA_RESTART for the second.
 *
 * Property under test: A's handler runs while each cocall waits.  The first
 * cocall then fails with EINTR, and the second one carries on and returns B's
 * reply.
 */
CHERIBSDTEST(colocation_signal_interrupts_cocall,
    "Check that a signal interrupts a caller's cocall that waits for a busy "
    "callee, and that the cocall then fails with EINTR, or carries on if the "
    "handler has SA_RESTART",
    .ct_child_func = colocation_signal_interrupts_cocall_child,
    .ct_xfail_reason =
	"The kernel holds the handler back for as long as the callee is busy, "
	"so the handler cannot interrupt the cocall")
{
	busy_callee_run(COLOCATION_SIGNAL_INTERRUPTS_COCALL_SERVICE);
	cheribsdtest_success();
}

#define	COLOCATION_SIGNAL_AFTER_REPLY_SERVICE	"colocation_signal_after_reply"

static volatile ptraddr_t signal_after_reply_handler_sp;

static void
signal_after_reply_handler(int sig __unused)
{

	signal_after_reply_handler_sp = cheri_getaddress(cheri_getstack());
}

static void __dead2
signal_after_reply_callee(void)
{
	volatile int *flagp;
	intcap_t buf = 0;

	/* The test process's cocall carries a pointer to its flag. */
	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");
	flagp = (volatile int *)buf;

	/* This coaccept() returns A's cocall, on A's thread. */
	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	/*
	 * Tell the test process that B's code runs on A's thread.  Then wait
	 * without a syscall, which would send B's code home, until the test
	 * process has sent A its signal.  Then make one, which sends B's code
	 * home, from where B then replies.
	 */
	*flagp = 1;
	while (*flagp == 1)
		;
	(void)getpid();

	for (;;) {
		if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
			err(EX_OSERR, "coaccept");
	}
}

static void __dead2
signal_after_reply_caller(void)
{
	struct timespec ts;
	void *stack;
	intcap_t buf = 0;
	void *target;

	target = child_wait_for_service(COLOCATION_SIGNAL_AFTER_REPLY_SERVICE);

	if (signal(SIGUSR1, signal_after_reply_handler) == SIG_ERR)
		err(EX_OSERR, "signal");

	if (cocall(target, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "cocall");

	/* B replies from B's thread, so the sleep first sends A's code home. */
	ts.tv_sec = 1;
	ts.tv_nsec = 0;
	(void)nanosleep(&ts, NULL);

	if (signal_after_reply_handler_sp == 0)
		errx(EX_SOFTWARE,
		    "the handler did not run before the sleep ended");

	stack = cheri_getstack();
	if (signal_after_reply_handler_sp < cheri_getbase(stack) ||
	    signal_after_reply_handler_sp >= cheri_getbase(stack) +
	    cheri_getlen(stack))
		errx(EX_SOFTWARE, "the handler ran on another stack");

	exit(0);
}

static void
colocation_signal_after_reply_child(void)
{
	if (coregister_wins(COLOCATION_SIGNAL_AFTER_REPLY_SERVICE))
		signal_after_reply_callee();	/* callee B */

	signal_after_reply_caller();		/* caller A */
}

/*
 * Two colocated processes share the test process P's vmspace: B is the callee
 * and A is the caller.  P sends A a signal while A's cocall runs B's code on
 * A's thread.  B then makes a syscall, which sends B's code home, and replies
 * from there.  A then sleeps.
 *
 * Property under test: A's handler runs before A's sleep ends, on A's own
 * stack.
 */
CHERIBSDTEST(colocation_signal_after_reply,
    "Check that a signal sent to a caller while its callee's code runs on the "
    "caller's thread reaches its handler before the caller's next sleep ends, "
    "on the caller's own stack",
    .ct_child_func = colocation_signal_after_reply_child)
{
	volatile int flag = 0;
	void *target;
	intcap_t buf;
	pid_t callee, caller;
	int status;

	callee = fork();
	if (callee == -1)
		cheribsdtest_failure_err("fork");

	if (callee == 0)
		cheribsdtest_coexec_child();

	target = wait_for_service(COLOCATION_SIGNAL_AFTER_REPLY_SERVICE,
	    callee);

	buf = (intcap_t)&flag;
	cocall_or_fail(target, &buf, sizeof(buf), &buf, sizeof(buf));

	caller = fork();
	if (caller == -1)
		cheribsdtest_failure_err("fork");

	if (caller == 0)
		cheribsdtest_coexec_child();

	/* If A exits early, waitpid(2) below reports its status. */
	while (flag == 0 && kinfo_proc_of(caller).ki_stat != SZOMB)
		usleep(1000);

	if (kill(caller, SIGUSR1) != 0)
		cheribsdtest_failure_err("kill");
	flag = 2;

	if (waitpid(caller, &status, 0) != caller)
		cheribsdtest_failure_err("waitpid");

	CHERIBSDTEST_VERIFY2(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "caller status 0x%x", status);

	cheribsdtest_success();
}

#define	COLOCATION_SIGNAL_WHILE_VACANT_SERVICE	"colocation_signal_while_vacant"

/*
 * How many times the test process checks, a millisecond apart, whether TA
 * sleeps, and at how many of them TA must be asleep.  A thread that keeps
 * waking for a held signal is awake nearly all the time.  TA need not be asleep
 * at every check, because it may wake briefly once a clock tick to look at the
 * signal again.
 */
#define	SIGNAL_WHILE_VACANT_CHECKS	100
#define	SIGNAL_WHILE_VACANT_ASLEEP	90

/* A's cocall waits for B's reply, so this handler must not run. */
static void
signal_while_vacant_handler(int sig __unused)
{

	_exit(EX_SOFTWARE);
}

static void __dead2
signal_while_vacant_callee(void)
{
	intcap_t buf = 0;

	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	/*
	 * B's code runs on TA.  pause(3) makes a syscall, which sends B's code
	 * home to TB, and B never replies.
	 */
	for (;;)
		pause();
}

static void __dead2
signal_while_vacant_caller(void)
{
	intcap_t buf = 0;
	void *target;

	target = child_wait_for_service(COLOCATION_SIGNAL_WHILE_VACANT_SERVICE);

	if (signal(SIGINT, signal_while_vacant_handler) == SIG_ERR)
		err(EX_OSERR, "signal");

	if (cocall(target, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "cocall");

	errx(EX_SOFTWARE, "the cocall returned");
}

static void
colocation_signal_while_vacant_child(void)
{
	if (coregister_wins(COLOCATION_SIGNAL_WHILE_VACANT_SERVICE))
		signal_while_vacant_callee();	/* callee B */

	signal_while_vacant_caller();		/* caller A */
}

/*
 * Returns once A sleeps in covacate(2).  Fails the test if A has exited, as it
 * does if its handler runs.
 */
static void
signal_while_vacant_wait_for_sleep(pid_t caller)
{
	pid_t waited;
	int status;

	while (!is_asleep_in(caller, "covacate")) {
		waited = waitpid(caller, &status, WNOHANG);
		if (waited == -1)
			cheribsdtest_failure_err("waitpid");

		if (waited != 0)
			cheribsdtest_failure_errx(
			    "caller ended before SIGTERM: status 0x%x", status);

		usleep(1000);
	}
}

/*
 * Two colocated processes share the test process P's vmspace: B is the callee
 * and A is the caller, with kernel threads TA and TB.  B's code makes a syscall
 * on TA, which sends it home to TB, where B holds A's cocall without replying.
 * TA then waits in covacate(2) with no code on it.  P sends A SIGINT, which A
 * catches, and then SIGTERM, which A does not.
 *
 *	A>B	=> {TA->B, (A)}
 *	B@	=> {(A)}	SIGINT, then SIGTERM, to A
 *
 * Property under test: A's handler does not run while A's cocall waits, TA
 * goes back to sleep once the SIGINT has woken it, and the SIGTERM ends A.
 */
CHERIBSDTEST(colocation_signal_while_vacant,
    "Check that a caught signal to a caller waits while the caller's cocall "
    "waits for its reply, and that SIGTERM still ends the caller",
    .ct_child_func = colocation_signal_while_vacant_child)
{
	pid_t callee, caller;
	int asleep, i, status;

	callee = fork();
	if (callee == -1)
		cheribsdtest_failure_err("fork");

	if (callee == 0)
		cheribsdtest_coexec_child();

	(void)wait_for_service(COLOCATION_SIGNAL_WHILE_VACANT_SERVICE, callee);

	caller = fork();
	if (caller == -1)
		cheribsdtest_failure_err("fork");

	if (caller == 0)
		cheribsdtest_coexec_child();

	signal_while_vacant_wait_for_sleep(caller);

	if (kill(caller, SIGINT) != 0)
		cheribsdtest_failure_err("kill");

	signal_while_vacant_wait_for_sleep(caller);
	asleep = 0;
	for (i = 0; i < SIGNAL_WHILE_VACANT_CHECKS; i++) {
		usleep(1000);
		if (is_asleep_in(caller, "covacate"))
			asleep++;
	}
	CHERIBSDTEST_VERIFY2(asleep >= SIGNAL_WHILE_VACANT_ASLEEP,
	    "caller's thread was asleep at only %d of %d checks while its "
	    "signal waited", asleep, SIGNAL_WHILE_VACANT_CHECKS);

	if (kill(caller, SIGTERM) != 0)
		cheribsdtest_failure_err("kill");

	if (waitpid(caller, &status, 0) != caller)
		cheribsdtest_failure_err("waitpid");

	CHERIBSDTEST_VERIFY2(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM,
	    "caller status 0x%x", status);

	cheribsdtest_success();
}

#define	COLOCATION_SIGNAL_AFTER_HOSTING_SERVICE				\
	"colocation_signal_after_hosting"

/* How long the test process waits for B's handler once A has exited. */
#define	SIGNAL_AFTER_HOSTING_WAIT_SEC	5

static void
signal_after_hosting_handler(int sig __unused)
{

	_exit(0);
}

/*
 * Serves the test process's cocall and then A's, and waits in coaccept() for
 * B's SIGUSR1 handler to end B.
 */
static void __dead2
signal_after_hosting_serve(void)
{
	intcap_t flagp;
	intcap_t buf = 0;

	/* The test process's cocall carries a pointer to its flag. */
	if (coaccept(NULL, &buf, sizeof(buf), &flagp, sizeof(flagp)) < 0)
		err(EX_OSERR, "coaccept");

	/* This coaccept() returns A's cocall, on A's thread. */
	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	/*
	 * Any syscall would do.  It sends B's code home to B's thread, from
	 * where B replies.
	 */
	(void)getpid();

	/* B's handler ends B while B waits here for its next cocall. */
	if (coaccept(NULL, &flagp, sizeof(flagp), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	errx(EX_SOFTWARE, "coaccept returned");
}

static void __dead2
signal_after_hosting_callee(void)
{
	if (signal(SIGUSR1, signal_after_hosting_handler) == SIG_ERR)
		err(EX_OSERR, "signal");

	signal_after_hosting_serve();
}

static void __dead2
signal_after_hosting_caller(void)
{
	volatile int *flag;
	intcap_t buf = 0;
	void *target;

	target = child_wait_for_service(
	    COLOCATION_SIGNAL_AFTER_HOSTING_SERVICE);

	/* B replies with a pointer to the test process's flag. */
	if (cocall(target, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "cocall");
	flag = (volatile int *)buf;

	/*
	 * Tell the test process that A's code runs on B's thread.  Then wait
	 * without a syscall, which would send A's code home, until the test
	 * process has sent B its signal.  Then make one, which sends A's code
	 * home before it ends A.
	 */
	*flag = 1;
	while (*flag == 1)
		;
	_exit(0);
}

static void
colocation_signal_after_hosting_child(void)
{
	if (coregister_wins(COLOCATION_SIGNAL_AFTER_HOSTING_SERVICE))
		signal_after_hosting_callee();	/* callee B */

	signal_after_hosting_caller();		/* caller A */
}

/*
 * Starts B, gives it a pointer to the flag, and starts A.  Once A's code sets
 * the flag, from B's thread, sends B SIGUSR1 and sets the flag again.  Fails
 * the test unless A exits with status 0 and B's handler then ends B with
 * status 0.
 */
static void
signal_after_hosting_run(const char *service)
{
	volatile int flag = 0;
	time_t deadline;
	void *target;
	intcap_t buf;
	pid_t callee, caller, waited;
	int status;

	callee = fork();
	if (callee == -1)
		cheribsdtest_failure_err("fork");

	if (callee == 0)
		cheribsdtest_coexec_child();

	target = wait_for_service(service, callee);

	buf = (intcap_t)&flag;
	cocall_or_fail(target, &buf, sizeof(buf), &buf, sizeof(buf));

	caller = fork();
	if (caller == -1)
		cheribsdtest_failure_err("fork");

	if (caller == 0)
		cheribsdtest_coexec_child();

	/* If A exits early, waitpid(2) below reports its status. */
	while (flag == 0 && kinfo_proc_of(caller).ki_stat != SZOMB)
		usleep(1000);

	if (kill(callee, SIGUSR1) != 0)
		cheribsdtest_failure_err("kill");
	flag = 2;

	if (waitpid(caller, &status, 0) != caller)
		cheribsdtest_failure_err("waitpid");

	CHERIBSDTEST_VERIFY2(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "caller status 0x%x", status);

	/*
	 * WNOWAIT leaves the callee a zombie, so its pid cannot be reused
	 * before the atexit handler from wait_for_service() sends it SIGKILL.
	 */
	deadline = time(NULL) + SIGNAL_AFTER_HOSTING_WAIT_SEC;
	while ((waited = waitpid(callee, &status, WNOHANG | WNOWAIT)) == 0 &&
	    time(NULL) < deadline)
		usleep(1000);
	if (waited == -1)
		cheribsdtest_failure_err("waitpid");

	CHERIBSDTEST_VERIFY2(waited == callee,
	    "the callee's handler did not run within %d seconds",
	    SIGNAL_AFTER_HOSTING_WAIT_SEC);

	CHERIBSDTEST_VERIFY2(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "callee status 0x%x", status);
}

/*
 * Two colocated processes share the test process P's vmspace: B is the callee
 * and A is the caller, with kernel threads TA and TB.  P cocalls B first, to
 * give B a pointer to P's flag, which B passes on to A in its reply.  B's code
 * makes a syscall on TA, which sends it home, and B replies to A from TB.  P
 * sends B a signal while A's code runs on TB.  P then sets the flag again, and
 * A makes a syscall, which sends A's code home.
 *
 *	P>B
 *	P<B
 *	A>B	=> {TA->B, (A)}
 *	B@	=> {(A)}
 *	A<B	=> {TB->A}	SIGUSR1 to B
 *	A@	=> {}
 *
 * Property under test: B's handler runs once A's code has left TB.
 */
CHERIBSDTEST(colocation_signal_after_hosting,
    "Check that a signal sent to a callee while its caller's code runs on the "
    "callee's thread reaches the callee's handler once that code has been "
    "sent home",
    .ct_child_func = colocation_signal_after_hosting_child)
{
	signal_after_hosting_run(COLOCATION_SIGNAL_AFTER_HOSTING_SERVICE);
	cheribsdtest_success();
}

#define	COLOCATION_KILL_WHILE_HOSTING_SERVICE	"colocation_kill_while_hosting"

/* How long the test process waits for SIGTERM to end A, and then for B. */
#define	KILL_WHILE_HOSTING_WAIT_SEC	5

static void __dead2
kill_while_hosting_callee(void)
{
	volatile int *flag;
	intcap_t flagp;
	intcap_t buf = 0;

	/* The test process's cocall carries a pointer to its flag. */
	if (coaccept(NULL, &buf, sizeof(buf), &flagp, sizeof(flagp)) < 0)
		err(EX_OSERR, "coaccept");
	flag = (volatile int *)flagp;

	/* This coaccept() returns A's cocall, on A's thread. */
	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	/*
	 * Run without a syscall, which would send B's code home, until the
	 * test process sets the flag again, once A has ended.
	 */
	*flag = 1;
	while (*flag == 1)
		;
	_exit(0);
}

static void __dead2
kill_while_hosting_caller(void)
{
	intcap_t buf = 0;
	void *target;

	target = child_wait_for_service(COLOCATION_KILL_WHILE_HOSTING_SERVICE);

	if (cocall(target, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "cocall");

	errx(EX_SOFTWARE, "the cocall returned");
}

static void
colocation_kill_while_hosting_child(void)
{
	if (coregister_wins(COLOCATION_KILL_WHILE_HOSTING_SERVICE))
		kill_while_hosting_callee();	/* callee B */

	kill_while_hosting_caller();		/* caller A */
}

/*
 * Two colocated processes share the test process P's vmspace: B is the callee
 * and A is the caller, with kernel threads TA and TB.  P cocalls B first, to
 * give B a pointer to P's flag.  While B's code runs on TA without a syscall,
 * P sends A SIGTERM, which A does not catch.  Once A has ended, P sets the
 * flag, and B's code then ends B.
 *
 *	P>B
 *	P<B
 *	A>B	=> {TA->B, (A)}	SIGTERM to A
 *
 * Property under test: the SIGTERM ends A while B's code runs on TA, and B's
 * code carries on.
 */
CHERIBSDTEST(colocation_kill_while_hosting,
    "Check that SIGTERM ends a caller while its callee's code runs on the "
    "caller's thread, and that the callee's code carries on",
    .ct_child_func = colocation_kill_while_hosting_child)
{
	volatile int flag = 0;
	time_t deadline;
	void *target;
	intcap_t buf;
	pid_t callee, caller, waited;
	int status;

	callee = fork();
	if (callee == -1)
		cheribsdtest_failure_err("fork");

	if (callee == 0)
		cheribsdtest_coexec_child();

	target = wait_for_service(COLOCATION_KILL_WHILE_HOSTING_SERVICE,
	    callee);

	buf = (intcap_t)&flag;
	cocall_or_fail(target, &buf, sizeof(buf), &buf, sizeof(buf));

	caller = fork();
	if (caller == -1)
		cheribsdtest_failure_err("fork");

	if (caller == 0)
		cheribsdtest_coexec_child();

	while (flag == 0)
		usleep(1000);

	if (kill(caller, SIGTERM) != 0)
		cheribsdtest_failure_err("kill");

	deadline = time(NULL) + KILL_WHILE_HOSTING_WAIT_SEC;
	while ((waited = waitpid(caller, &status, WNOHANG)) == 0 &&
	    time(NULL) < deadline)
		usleep(1000);
	if (waited == -1)
		cheribsdtest_failure_err("waitpid");

	/*
	 * Let B's code end B.  If that code still runs on TA, its _exit(2)
	 * first sends it home.
	 */
	flag = 2;

	CHERIBSDTEST_VERIFY2(waited == caller,
	    "SIGTERM did not end the caller within %d seconds",
	    KILL_WHILE_HOSTING_WAIT_SEC);

	CHERIBSDTEST_VERIFY2(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM,
	    "caller status 0x%x", status);

	/*
	 * WNOWAIT leaves the callee a zombie, so its pid cannot be reused
	 * before the atexit handler from wait_for_service() sends it SIGKILL.
	 */
	deadline = time(NULL) + KILL_WHILE_HOSTING_WAIT_SEC;
	while ((waited = waitpid(callee, &status, WNOHANG | WNOWAIT)) == 0 &&
	    time(NULL) < deadline)
		usleep(1000);
	if (waited == -1)
		cheribsdtest_failure_err("waitpid");

	CHERIBSDTEST_VERIFY2(waited == callee,
	    "the callee did not end within %d seconds of the caller",
	    KILL_WHILE_HOSTING_WAIT_SEC);

	CHERIBSDTEST_VERIFY2(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "callee status 0x%x", status);

	cheribsdtest_success();
}

#ifdef CHERIBSD_THREAD_TESTS
/* How long a client's exit, or its cocall to an idle callee, may take. */
#define	THREADED_CALLER_LIMIT_SEC	5

/* How long A may take to start and to reach B. */
#define	THREADED_CALLER_START_LIMIT_SEC	15

/* How and when T2 ends A, and the flags that it waits for. */
struct threaded_caller_end {
	void		(*end)(void);
	bool		 after_reply;
	atomic_bool	 hosting;	/* B's code is on TA */
	atomic_bool	 returned;	/* A's cocall has returned */
};

/* What the test process P shares with B. */
struct threaded_caller_shared {
	atomic_bool	hosting;	/* B's code is on TA */
	atomic_bool	release;	/* B's code on TA may reply */
};

static void __dead2
threaded_caller_callee(void)
{
	struct threaded_caller_shared *shared;
	atomic_bool *hosting;
	intcap_t buf = 0;

	/* P's cocall delivers a pointer to what P shares. */
	if (coaccept(NULL, &buf, sizeof(buf), &shared, sizeof(shared)) < 0)
		err(EX_OSERR, "coaccept");

	/* A's cocall delivers a pointer to A's flag. */
	if (coaccept(NULL, &buf, sizeof(buf), &hosting, sizeof(hosting)) < 0)
		err(EX_OSERR, "coaccept");

	/*
	 * On TA.  Tell P first, because T2 can end A as soon as A's flag is
	 * set.  A syscall would move B's code off TA, so spin without one.
	 */
	atomic_store(&shared->hosting, true);
	atomic_store(hosting, true);
	while (!atomic_load(&shared->release))
		;

	for (;;) {
		if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
			err(EX_OSERR, "coaccept");
	}
}

/* A's second thread, T2, which ends A's process. */
static void *
threaded_caller_t2(void *arg)
{
	struct threaded_caller_end *how = arg;

	while (!atomic_load(how->after_reply ? &how->returned : &how->hosting))
		usleep(1000);

	how->end();
	errx(EX_SOFTWARE, "T2 did not end the process");
}

static void __dead2
threaded_caller_caller(void *target, struct threaded_caller_end *how)
{
	atomic_bool *hosting;
	intcap_t buf = 0;
	pthread_t t2;
	int error;

	error = pthread_create(&t2, NULL, threaded_caller_t2, how);
	if (error != 0)
		errc(EX_OSERR, error, "pthread_create");

	hosting = &how->hosting;
	if (cocall(target, &hosting, sizeof(hosting), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "cocall");

	atomic_store(&how->returned, true);
	for (;;)
		pause();
}

/* The three children: callee B, caller A, and later client C. */
static void
threaded_caller_child(const char *service, const char *caller_service,
    struct threaded_caller_end *how)
{
	void *target;
	intcap_t buf = 0;

	if (coregister_wins(service))
		threaded_caller_callee();		/* callee B */

	target = child_wait_for_service(service);
	if (coregister_wins(caller_service))
		threaded_caller_caller(target, how);	/* caller A */

	/* client C */
	if (cocall(target, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "cocall");
	_exit(0);
}

static bool
threaded_caller_child_ends(pid_t pid, int *statusp)
{
	time_t deadline;
	pid_t waited;

	deadline = time(NULL) + THREADED_CALLER_LIMIT_SEC;
	while ((waited = waitpid(pid, statusp, WNOHANG)) == 0) {
		if (time(NULL) >= deadline)
			return (false);
		usleep(1000);
	}
	if (waited != pid)
		cheribsdtest_failure_err("waitpid");

	return (true);
}

static void
threaded_caller_check_status(const char *name, int status)
{
	CHERIBSDTEST_VERIFY2(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "%s status 0x%x", name, status);
}

static void
threaded_caller_run(const char *service, const char *caller_service,
    bool release_at_once)
{
	struct threaded_caller_shared shared;
	struct threaded_caller_shared *sharedp;
	void *target;
	intcap_t buf = 0;
	time_t deadline;
	pid_t callee, caller, client;
	int status;

	atomic_init(&shared.hosting, false);
	atomic_init(&shared.release, release_at_once);

	callee = fork();
	if (callee == -1)
		cheribsdtest_failure_err("fork");

	if (callee == 0)
		cheribsdtest_coexec_child();

	target = wait_for_service(service, callee);

	sharedp = &shared;
	cocall_or_fail(target, &sharedp, sizeof(sharedp), &buf, sizeof(buf));

	caller = fork();
	if (caller == -1)
		cheribsdtest_failure_err("fork");

	if (caller == 0)
		cheribsdtest_coexec_child();

	/* However slowly A starts, its time to end starts with B's code on TA. */
	deadline = time(NULL) + THREADED_CALLER_START_LIMIT_SEC;
	while (!atomic_load(&shared.hosting)) {
		if (time(NULL) >= deadline)
			cheribsdtest_failure_errx("B's code did not reach TA "
			    "within %d seconds",
			    THREADED_CALLER_START_LIMIT_SEC);
		usleep(1000);
	}

	/*
	 * A may end at once, or only when B's code has left TA, so if A does
	 * not end while B's code spins, let that code reply.
	 */
	if (!threaded_caller_child_ends(caller, &status)) {
		atomic_store(&shared.release, true);
		if (!threaded_caller_child_ends(caller, &status))
			cheribsdtest_failure_errx("A did not end within %d "
			    "seconds of B's reply", THREADED_CALLER_LIMIT_SEC);
	}
	threaded_caller_check_status("A", status);
	atomic_store(&shared.release, true);

	/*
	 * The kernel removed A's name when TA ended.  Take the name here, or C
	 * would register it and run as a second A.
	 */
	if (coregister(caller_service, NULL) != 0)
		cheribsdtest_failure_err("coregister");

	client = fork();
	if (client == -1)
		cheribsdtest_failure_err("fork");

	if (client == 0)
		cheribsdtest_coexec_child();

	if (!threaded_caller_child_ends(client, &status))
		cheribsdtest_failure_errx("C's cocall to B did not return "
		    "within %d seconds of A's end", THREADED_CALLER_LIMIT_SEC);
	threaded_caller_check_status("C", status);

	cheribsdtest_success();
}

static void
threaded_caller_end_by_exit(void)
{

	_exit(0);
}

#define	COLOCATION_THREADED_CALLER_EXIT_SERVICE				\
	"colocation_threaded_caller_exit"

static void
colocation_threaded_caller_exit_child(void)
{
	static struct threaded_caller_end how = {
		.end = threaded_caller_end_by_exit,
	};

	threaded_caller_child(COLOCATION_THREADED_CALLER_EXIT_SERVICE,
	    COLOCATION_THREADED_CALLER_EXIT_SERVICE "_caller", &how);
}

/*
 * Three colocated processes share the test process P's vmspace: B is the
 * callee, A is a caller with threads TA and T2, and C is a client that cocalls
 * B once A has ended.  P cocalls B first, to give B a pointer to the flags that
 * the two share.
 *
 *	A>B		=> {TA->B, (A)}
 *	T2 ends A	|= {TB->B}
 *	C>B
 *	C<B
 *
 * Property under test: when T2 ends A's process while B's code runs on TA, B
 * keeps its code, and C's cocall to B returns.
 */
CHERIBSDTEST(colocation_threaded_caller_exit,
    "Check that a callee still serves other clients after a caller's second "
    "thread calls exit(2) while the callee's code runs on its first",
    .ct_child_func = colocation_threaded_caller_exit_child,
    .ct_xfail_reason =
	"An exit ends a caller's thread together with the callee's code that "
	"runs on it, so the callee never replies and its lock stays taken")
{
	threaded_caller_run(COLOCATION_THREADED_CALLER_EXIT_SERVICE,
	    COLOCATION_THREADED_CALLER_EXIT_SERVICE "_caller", false);
}

#define	COLOCATION_THREADED_CALLER_EXIT_AFTER_REPLY_SERVICE		\
	"colocation_threaded_caller_exit_after_reply"

static void
colocation_threaded_caller_exit_after_reply_child(void)
{
	static struct threaded_caller_end how = {
		.end = threaded_caller_end_by_exit,
		.after_reply = true,
	};

	threaded_caller_child(
	    COLOCATION_THREADED_CALLER_EXIT_AFTER_REPLY_SERVICE,
	    COLOCATION_THREADED_CALLER_EXIT_AFTER_REPLY_SERVICE "_caller",
	    &how);
}

/*
 * The control for the test above: T2 ends A only once B has replied to
 * A's cocall, so no code of B's is on TA.
 */
CHERIBSDTEST(colocation_threaded_caller_exit_after_reply,
    "Check that a callee still serves other clients after a caller's second "
    "thread calls exit(2) once the callee has replied to its first",
    .ct_child_func = colocation_threaded_caller_exit_after_reply_child)
{
	threaded_caller_run(COLOCATION_THREADED_CALLER_EXIT_AFTER_REPLY_SERVICE,
	    COLOCATION_THREADED_CALLER_EXIT_AFTER_REPLY_SERVICE "_caller",
	    true);
}

static void
threaded_caller_end_by_exec(void)
{

	execl("/usr/bin/true", "true", (char *)NULL);
	err(EX_OSERR, "execl");
}

#define	COLOCATION_THREADED_CALLER_EXEC_SERVICE				\
	"colocation_threaded_caller_exec"

static void
colocation_threaded_caller_exec_child(void)
{
	static struct threaded_caller_end how = {
		.end = threaded_caller_end_by_exec,
	};

	threaded_caller_child(COLOCATION_THREADED_CALLER_EXEC_SERVICE,
	    COLOCATION_THREADED_CALLER_EXEC_SERVICE "_caller", &how);
}

CHERIBSDTEST(colocation_threaded_caller_exec,
    "Check that a callee still serves other clients after a caller's second "
    "thread calls execve(2) while the callee's code runs on its first",
    .ct_child_func = colocation_threaded_caller_exec_child,
    /*
     * XXX: execve(2) ends TA once A has its new address space, which TA's SCB
     * is not in.  With INVARIANTS, colocation_thread_exit() then panics.
     */
    .ct_check_skip = skip_known_panic,
    .ct_xfail_reason =
	"An execve(2) ends the caller's other thread where its SCB is not "
	"mapped")
{
	threaded_caller_run(COLOCATION_THREADED_CALLER_EXEC_SERVICE,
	    COLOCATION_THREADED_CALLER_EXEC_SERVICE "_caller", false);
}

#define	COLOCATION_THREADED_CALLER_EXEC_AFTER_REPLY_SERVICE		\
	"colocation_threaded_caller_exec_after_reply"

static void
colocation_threaded_caller_exec_after_reply_child(void)
{
	static struct threaded_caller_end how = {
		.end = threaded_caller_end_by_exec,
		.after_reply = true,
	};

	threaded_caller_child(
	    COLOCATION_THREADED_CALLER_EXEC_AFTER_REPLY_SERVICE,
	    COLOCATION_THREADED_CALLER_EXEC_AFTER_REPLY_SERVICE "_caller",
	    &how);
}

CHERIBSDTEST(colocation_threaded_caller_exec_after_reply,
    "Check that a callee still serves other clients after a caller's second "
    "thread calls execve(2) once the callee has replied to its first",
    .ct_child_func = colocation_threaded_caller_exec_after_reply_child,
    /* XXX: panics as colocation_threaded_caller_exec does. */
    .ct_check_skip = skip_known_panic,
    .ct_xfail_reason =
	"An execve(2) ends the caller's other thread where its SCB is not "
	"mapped")
{
	threaded_caller_run(COLOCATION_THREADED_CALLER_EXEC_AFTER_REPLY_SERVICE,
	    COLOCATION_THREADED_CALLER_EXEC_AFTER_REPLY_SERVICE "_caller",
	    true);
}

#endif /* CHERIBSD_THREAD_TESTS */

/*
 * execve(2) must leave the new program without the calling thread's SCB, which
 * is not in the new address space.  A program that only exits makes syscalls,
 * and each of them reads the thread's SCB if it has one.
 */
CHERIBSDTEST(colocation_exec_with_scb,
    "Check that a program runs after execve(2) from a thread with an SCB",
    /*
     * XXX: the thread keeps its pointer to the old SCB, so the kernel kills the
     * new program at its first syscall.  With INVARIANTS, its exit then panics.
     */
    .ct_check_skip = skip_known_panic,
    .ct_xfail_reason =
	"execve(2) leaves the thread with a pointer to its old SCB")
{
	pid_t child;
	int status;

	child = fork();
	if (child == -1)
		cheribsdtest_failure_err("fork");

	if (child == 0) {
		if (cosetup(COSETUP_COCALL) != 0)
			err(EX_OSERR, "cosetup");

		execl("/usr/bin/true", "true", (char *)NULL);
		err(EX_OSERR, "execl");
	}

	if (waitpid(child, &status, 0) != child)
		cheribsdtest_failure_err("waitpid");

	CHERIBSDTEST_VERIFY2(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child status 0x%x", status);

	cheribsdtest_success();
}

#define	COLOCATION_EXEC_CALLEE_SERVICE	"colocation_exec_callee"

static void __dead2
exec_callee_callee(void)
{

	if (cosetup(COSETUP_COACCEPT) != 0)
		err(EX_OSERR, "cosetup");

	if (coregister(COLOCATION_EXEC_CALLEE_SERVICE, NULL) != 0)
		err(EX_OSERR, "coregister");

	/* Wait until the test has looked up the service. */
	raise(SIGSTOP);

	/* The new program stops, so that it is still there for the cocall. */
	execl("/bin/sh", "sh", "-c", "kill -STOP $$", (char *)NULL);
	err(EX_OSERR, "execl");
}

CHERIBSDTEST(colocation_exec_callee,
    "Check that a cocall to a callee that has called execve(2) fails with "
    "ENOLINK",
    .ct_child_func = exec_callee_callee,
    /* XXX: panics as colocation_exec_with_scb does. */
    .ct_check_skip = skip_known_panic,
    .ct_xfail_reason =
	"execve(2) leaves the thread with a pointer to its old SCB")
{
	void *target;
	intcap_t buf = 0;
	ssize_t received;
	pid_t callee;
	int status;

	callee = fork();
	if (callee == -1)
		cheribsdtest_failure_err("fork");

	if (callee == 0)
		cheribsdtest_coexec_child();

	target = wait_for_service(COLOCATION_EXEC_CALLEE_SERVICE, callee);

	if (waitpid(callee, &status, WUNTRACED) != callee)
		cheribsdtest_failure_err("waitpid");

	CHERIBSDTEST_VERIFY2(WIFSTOPPED(status), "callee status 0x%x", status);

	if (kill(callee, SIGCONT) != 0)
		cheribsdtest_failure_err("kill");

	if (waitpid(callee, &status, WUNTRACED) != callee)
		cheribsdtest_failure_err("waitpid");

	CHERIBSDTEST_VERIFY2(WIFSTOPPED(status),
	    "new program's status 0x%x", status);

	received = cocall(target, &buf, sizeof(buf), &buf, sizeof(buf));

	CHERIBSDTEST_VERIFY2(received == -1 && errno == ENOLINK,
	    "cocall returned %zd with errno %d, expected ENOLINK", received,
	    errno);

	cheribsdtest_success();
}

/* cheribsdtest-scb-page is built only for a purecap world's own ABI. */
#if defined(__CHERI_PURE_CAPABILITY__) && !defined(COMPAT_LIBCOMPAT)
#define	EXEC_SCB_PAGE_PROGRAM	"/bin/cheribsdtest-scb-page"
#define	EXEC_SCB_PAGE_CHUNK	(1024 * 1024)

/* Return the address of the page of zeroes in EXEC_SCB_PAGE_PROGRAM. */
static ptraddr_t
exec_scb_page_address(void)
{
	FILE *fp;
	unsigned long address;

	fp = popen(EXEC_SCB_PAGE_PROGRAM " address", "r");
	if (fp == NULL)
		cheribsdtest_failure_err("popen");

	if (fscanf(fp, "%lx", &address) != 1)
		cheribsdtest_failure_errx("%s printed no address",
		    EXEC_SCB_PAGE_PROGRAM);

	if (pclose(fp) != 0)
		cheribsdtest_failure_errx("%s failed", EXEC_SCB_PAGE_PROGRAM);

	return (address);
}

static bool
exec_scb_page_reserve(ptraddr_t start, size_t len)
{

	return (mmap((void *)(uintptr_t)start, len, PROT_NONE,
	    MAP_ANON | MAP_PRIVATE | MAP_FIXED | MAP_EXCL, -1, 0) !=
	    MAP_FAILED);
}

/*
 * Give the calling thread an SCB at address.  cosetup(2) uses the first free
 * page of the address space, so first fill every hole below address.
 */
static void
exec_scb_page_cosetup(ptraddr_t address)
{
	void *code, *data;
	ptraddr_t chunk, page;
	size_t len;

	for (chunk = 0; chunk < address; chunk += len) {
		len = MIN(EXEC_SCB_PAGE_CHUNK, address - chunk);
		if (chunk != 0 && exec_scb_page_reserve(chunk, len))
			continue;

		/* Part of the chunk is in use, so fill it page by page. */
		for (page = chunk; page < chunk + len; page += PAGE_SIZE)
			(void)exec_scb_page_reserve(page, PAGE_SIZE);
	}

	if (_cosetup(COSETUP_COCALL, &code, &data) != 0)
		err(EX_OSERR, "_cosetup");

	if (cheri_getaddress(data) != address)
		errx(EX_SOFTWARE, "the SCB is at %#lx, not %#lx",
		    (unsigned long)cheri_getaddress(data),
		    (unsigned long)address);
}

/* Run child(address) in a new process, and check how its new program ends. */
static void
exec_scb_page_run(void (*child)(ptraddr_t))
{
	ptraddr_t address;
	pid_t pid;
	int status;

	address = exec_scb_page_address();

	pid = fork();
	if (pid == -1)
		cheribsdtest_failure_err("fork");

	if (pid == 0) {
		child(address);
		execl(EXEC_SCB_PAGE_PROGRAM, EXEC_SCB_PAGE_PROGRAM,
		    (char *)NULL);
		err(EX_OSERR, "execl");
	}

	if (waitpid(pid, &status, 0) != pid)
		cheribsdtest_failure_err("waitpid");

	CHERIBSDTEST_VERIFY2(WIFEXITED(status), "child status 0x%x", status);

	CHERIBSDTEST_VERIFY2(WEXITSTATUS(status) != 1,
	    "the kernel changed the new program's page");

	CHERIBSDTEST_VERIFY2(WEXITSTATUS(status) != 2,
	    "the kernel uses the new program's page as an SCB");

	CHERIBSDTEST_VERIFY2(WEXITSTATUS(status) == 0,
	    "child exit status %d", WEXITSTATUS(status));

	cheribsdtest_success();
}

CHERIBSDTEST(colocation_exec_scb_page,
    "Check that the kernel does not take a new program's page for an SCB when "
    "the thread that called execve(2) had its SCB at that address",
    .ct_xfail_reason =
	"execve(2) leaves the thread with a pointer to its old SCB")
{
	exec_scb_page_run(exec_scb_page_cosetup);
}

#ifdef CHERIBSD_THREAD_TESTS
struct exec_scb_page_sibling {
	ptraddr_t	address;
	atomic_bool	ready;
};

static void *
exec_scb_page_sibling_start(void *arg)
{
	struct exec_scb_page_sibling *sibling = arg;

	exec_scb_page_cosetup(sibling->address);
	atomic_store(&sibling->ready, true);
	for (;;)
		pause();
}

static void
exec_scb_page_sibling_cosetup(ptraddr_t address)
{
	static struct exec_scb_page_sibling sibling;
	pthread_t thread;
	int error;

	sibling.address = address;
	error = pthread_create(&thread, NULL, exec_scb_page_sibling_start,
	    &sibling);
	if (error != 0)
		errc(EX_OSERR, error, "pthread_create");

	while (!atomic_load(&sibling.ready))
		usleep(1000);
}

CHERIBSDTEST(colocation_exec_sibling_scb_page,
    "Check that the kernel does not write to a new program's page when "
    "another thread of the process that called execve(2) had its SCB at that "
    "address",
    .ct_xfail_reason =
	"execve(2) ends the thread, and clears its SCB, in the new address "
	"space")
{
	exec_scb_page_run(exec_scb_page_sibling_cosetup);
}
#endif /* CHERIBSD_THREAD_TESTS */
#endif /* __CHERI_PURE_CAPABILITY__ && !COMPAT_LIBCOMPAT */

#define	COLOCATION_TWO_CALLEES_B_SERVICE	"colocation_two_callees_b"
#define	COLOCATION_TWO_CALLEES_C_SERVICE	"colocation_two_callees_c"

struct two_callees_bounds {
	ptraddr_t	base;
	size_t		length;
};

#define	TWO_CALLEES_CONTEXT_SLOTS	(sizeof(mcontext_t) / sizeof(void *))

struct two_callees_handler_record {
	atomic_bool			ran;
	size_t				cap_count;
	struct two_callees_bounds	caps[TWO_CALLEES_CONTEXT_SLOTS];
};

struct two_callees_reply {
	struct two_callees_handler_record	*handler_record;
	struct two_callees_bounds		 stack;
	pid_t					 pid;
};

/*
 * A signal handler cannot be given an argument of our own, so the handler
 * writes here, and each reply carries a pointer to it.
 */
static struct two_callees_handler_record two_callees_handler_record;

static struct two_callees_bounds
two_callees_bounds_of(const void *cap)
{
	struct two_callees_bounds bounds;

	bounds.base = cheri_getbase(cap);
	bounds.length = cheri_getlen(cap);
	return (bounds);
}

static void
two_callees_handler(int sig __unused, siginfo_t *info __unused, void *arg)
{
	struct two_callees_handler_record *record;
	const ucontext_t *uc = arg;
	void * const *slots;
	size_t i;

	record = &two_callees_handler_record;

	/*
	 * Read the context as capability-sized slots, so that the scan finds
	 * every tagged capability, whatever the architecture's register
	 * layout.
	 */
	slots = (void * const *)&uc->uc_mcontext;
	for (i = 0; i < TWO_CALLEES_CONTEXT_SLOTS; i++) {
		if (cheri_gettag(slots[i]))
			record->caps[record->cap_count++] =
			    two_callees_bounds_of(slots[i]);
	}
	atomic_store(&record->ran, true);

	/*
	 * Returning would resume the interrupted frame on C's thread, and that
	 * frame is B's if the test fails, so wait here until the test kills C.
	 */
	for (;;)
		pause();
}

static void __dead2
two_callees_callee(void)
{
	struct two_callees_reply reply;
	struct sigaction sa;
	intcap_t buf;

	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = two_callees_handler;
	sa.sa_flags = SA_SIGINFO;
	sigemptyset(&sa.sa_mask);
	if (sigaction(SIGUSR1, &sa, NULL) != 0)
		err(EX_OSERR, "sigaction");

	memset(&reply, 0, sizeof(reply));
	reply.handler_record = &two_callees_handler_record;
	reply.stack = two_callees_bounds_of(cheri_getstack());

	for (;;) {
		if (coaccept(NULL, &reply, sizeof(reply), &buf,
		    sizeof(buf)) < 0)
			err(EX_OSERR, "coaccept");

		/*
		 * Any syscall would do.  It sends the callee's code home, and
		 * the reply carries the pid it sees.
		 */
		reply.pid = getpid();
	}
}

static void
colocation_signal_after_two_callees_child(void)
{
	/* The test process starts C only once B has registered. */
	if (coregister_wins(COLOCATION_TWO_CALLEES_B_SERVICE))
		two_callees_callee();		/* callee B */

	if (coregister(COLOCATION_TWO_CALLEES_C_SERVICE, NULL) != 0)
		err(EX_OSERR, "coregister C");
	two_callees_callee();			/* callee C */
}

/* The callees that the test process has started, for its atexit handler. */
static pid_t two_callees_pids[2];
static int two_callees_pid_count;

static void
two_callees_kill_callees(void)
{
	kill_colocation_children(two_callees_pids, two_callees_pid_count, -1);
}

static void *
two_callees_start_callee(const char *service, pid_t *calleep)
{
	void *target;
	pid_t callee;

	callee = fork();
	if (callee == -1)
		cheribsdtest_failure_err("fork");

	if (callee == 0)
		cheribsdtest_coexec_child();

	two_callees_pids[two_callees_pid_count++] = callee;

	/*
	 * WNOWAIT leaves a callee that has exited a zombie, so that its pid
	 * cannot be reused before the atexit handler sends it SIGKILL.
	 */
	while (colookup(service, &target) != 0) {
		if (errno != ESRCH)
			cheribsdtest_failure_err("colookup");

		if (waitpid(callee, NULL, WNOHANG | WNOWAIT) != 0)
			cheribsdtest_failure_errx("callee exited before it "
			    "registered %s", service);

		usleep(1000);
	}

	*calleep = callee;
	return (target);
}

static bool
two_callees_overlap(const struct two_callees_bounds *a,
    const struct two_callees_bounds *b)
{
	return (a->base < b->base + b->length && b->base < a->base + a->length);
}

static void
two_callees_check_context(const struct two_callees_handler_record *record,
    const struct two_callees_bounds *b_stack)
{
	const struct two_callees_bounds *cap;
	size_t i;

	for (i = 0; i < record->cap_count; i++) {
		cap = &record->caps[i];
		if (two_callees_overlap(cap, b_stack))
			cheribsdtest_failure_errx("C's signal context holds a "
			    "capability with base %#lx and length %#zx, which "
			    "overlaps B's stack, with base %#lx and length "
			    "%#zx",
			    cap->base, cap->length, b_stack->base,
			    b_stack->length);
	}
}

/* Calls the switcher directly, and retries without a syscall. */
static void
two_callees_cocall(void *code, void *data, void *target,
    struct two_callees_reply *reply)
{
	intcap_t buf;

	/*
	 * cocall() retries after __usleep(), whose syscall would send A's code
	 * home to TA before the call to C.  The call to B comes through here
	 * too, so that it binds _cocall()'s PLT entry while A's code is at
	 * home: binding it during the call to C can make a syscall.
	 */
	buf = 0;
	while (_cocall(code, data, target, &buf, sizeof(buf), reply,
	    sizeof(*reply)) < 0) {
		if (errno != EAGAIN)
			cheribsdtest_failure_err("_cocall");
	}
}

/*
 * B and C are callees and the test process A is their caller, with kernel
 * threads TA, TB, and TC.  A calls B and then C, with no syscall in between,
 * and each callee makes a syscall in its call.  A then signals C, whose code
 * waits in coaccept().
 *
 *	A>B	=> {TA->B, (A)}
 *	B@	|= {TB->B}
 *	A<B	=> {TB->A}
 *	A>C	=> {TB->C, (A)}
 *	C@	|= {TC->C}
 *	A<C	=> {TC->A}
 *	A@	|= {TA->A}
 *	SIGUSR1 to C
 *
 * Property under test: C's signal context holds no capability to B's stack.
 */
CHERIBSDTEST(colocation_signal_after_two_callees,
    "Check that the signal context of a callee waiting in coaccept() holds "
    "no capability to another callee's stack, after a caller has called "
    "that callee and then this one, with no syscall in between",
    .ct_child_func = colocation_signal_after_two_callees_child)
{
	struct two_callees_reply b_reply, c_reply;
	struct two_callees_handler_record *record;
	void *b_target, *c_target;
	void *cocall_code;
	void *cocall_data;
	pid_t b, c, my_pid, observed_pid;
	time_t deadline;

	if (atexit(two_callees_kill_callees) != 0)
		cheribsdtest_failure_err("atexit");

	/*
	 * cosetup() keeps the sealed pair in variables private to libsys, so
	 * get a copy with the raw syscall.
	 */
	if (_cosetup(COSETUP_COCALL, &cocall_code, &cocall_data) != 0)
		cheribsdtest_failure_err("_cosetup");

	b_target = two_callees_start_callee(COLOCATION_TWO_CALLEES_B_SERVICE,
	    &b);
	c_target = two_callees_start_callee(COLOCATION_TWO_CALLEES_C_SERVICE,
	    &c);

	/*
	 * Wait until each callee's thread sleeps in covacate(2), in its first
	 * coaccept(), so that each callee's syscall below finds the callee's
	 * own thread vacant, and sends the callee's code home at the first try.
	 */
	while (!is_asleep_in(b, "covacate") || !is_asleep_in(c, "covacate"))
		usleep(1000);

	my_pid = getpid();
	memset(&b_reply, 0, sizeof(b_reply));
	memset(&c_reply, 0, sizeof(c_reply));

	two_callees_cocall(cocall_code, cocall_data, b_target, &b_reply);
	two_callees_cocall(cocall_code, cocall_data, c_target, &c_reply);

	/* A's first syscall after C's reply, while hosted on TC. */
	observed_pid = getpid();

	CHERIBSDTEST_VERIFY2(observed_pid == my_pid,
	    "caller's syscall returned pid %d, expected %d", observed_pid,
	    my_pid);
	CHERIBSDTEST_VERIFY2(b_reply.pid == b,
	    "B's syscall returned pid %d, expected %d", b_reply.pid, b);
	CHERIBSDTEST_VERIFY2(c_reply.pid == c,
	    "C's syscall returned pid %d, expected %d", c_reply.pid, c);

	/*
	 * Signal C only once TC sleeps in covacate(2) again, so that the signal
	 * finds C waiting in coaccept().
	 */
	while (!is_asleep_in(c, "covacate"))
		usleep(1000);

	if (kill(c, SIGUSR1) != 0)
		cheribsdtest_failure_err("kill");

	record = c_reply.handler_record;
	deadline = time(NULL) + 5;
	while (!atomic_load(&record->ran)) {
		if (time(NULL) >= deadline)
			cheribsdtest_failure_errx(
			    "C's handler did not run within 5 seconds");
		usleep(1000);
	}

	two_callees_check_context(record, &b_reply.stack);

	cheribsdtest_success();
}

#define	COLOCATION_REENTRANT_COACCEPT_SERVICE	"colocation_reentrant_coaccept"

static volatile sig_atomic_t reentrant_coaccept_errno;

static void
reentrant_coaccept_handler(int sig __unused)
{
	intcap_t buf = 0;

	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		reentrant_coaccept_errno = errno;

	/* Tell the test that this coaccept() has returned. */
	raise(SIGSTOP);
}

static void __dead2
reentrant_coaccept_callee(void)
{
	struct sigaction sa;
	intcap_t buf = 0;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = reentrant_coaccept_handler;
	sigemptyset(&sa.sa_mask);
	if (sigaction(SIGUSR1, &sa, NULL) != 0)
		err(EX_OSERR, "sigaction");

	if (cosetup(COSETUP_COACCEPT) != 0)
		err(EX_OSERR, "cosetup");

	if (coregister(COLOCATION_REENTRANT_COACCEPT_SERVICE, NULL) != 0)
		err(EX_OSERR, "coregister");

	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	buf = reentrant_coaccept_errno;
	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	errx(EX_SOFTWARE, "second coaccept returned");
}

CHERIBSDTEST(colocation_reentrant_coaccept,
    "Check that a coaccept from a signal handler that interrupts the "
    "callee's coaccept fails with EINVAL, and that a cocall still reaches "
    "the waiting coaccept",
    .ct_child_func = reentrant_coaccept_callee)
{
	void *target;
	intcap_t buf = 0;
	pid_t pid;
	int status;

	pid = fork();
	if (pid == -1)
		cheribsdtest_failure_err("fork");

	if (pid == 0)
		cheribsdtest_coexec_child();

	target = wait_for_service(COLOCATION_REENTRANT_COACCEPT_SERVICE, pid);

	while (!is_asleep_in(pid, "covacate"))
		usleep(1000);

	if (kill(pid, SIGUSR1) != 0)
		cheribsdtest_failure_err("kill");

	if (waitpid(pid, &status, WUNTRACED) != pid)
		cheribsdtest_failure_err("waitpid");

	CHERIBSDTEST_VERIFY2(WIFSTOPPED(status), "callee status 0x%x", status);

	if (kill(pid, SIGCONT) != 0)
		cheribsdtest_failure_err("kill");

	/*
	 * Wait until the handler has returned and the callee waits in
	 * covacate(2) again.  The callee's lock stays NULL while the handler
	 * runs, so a cocall sent before then would run the callee's code on
	 * the test's thread while the handler still runs on the callee's
	 * thread.
	 */
	while (!is_asleep_in(pid, "covacate"))
		usleep(1000);

	/*
	 * The callee replies with the errno from the handler's coaccept().
	 * The cocall reaches the waiting coaccept() only if the handler's
	 * coaccept() did not overwrite the callee's saved context.
	 */
	cocall_or_fail(target, &buf, sizeof(buf), &buf, sizeof(buf));

	if (buf != EINVAL)
		cheribsdtest_failure_errx("handler's coaccept gave errno %jd, "
		    "expected EINVAL", (intmax_t)buf);

	cheribsdtest_success();
}

CHERIBSDTEST(colocation_direct_covacate,
    "Check that covacate(2) fails unless the coaccept switcher calls it")
{
	if (syscall(SYS_covacate) != -1)
		cheribsdtest_failure_errx("covacate(2) returned");

	if (errno != EINVAL)
		cheribsdtest_failure_errx("covacate(2) failed with errno %d, "
		    "expected EINVAL", errno);

	cheribsdtest_success();
}

#define	COLOCATION_ONE_CALLEE_SERVICE	"colocation_one_callee_at_a_time"

/*
 * In 20 runs on a 4-CPU Morello board, the test failed after 33117 rounds on
 * average, and after 252501 at most.  The test runs at least 14 times the
 * average and twice the maximum, so that it misses the race in fewer than one
 * run in a million.
 */
#define	ONE_CALLEE_ROUNDS		1000000

/*
 * Long enough that, when two cocalls enter B together, the second enters B's
 * code before the first leaves it, and so sees the first.
 */
#define	ONE_CALLEE_SERVICE_ITERATIONS	1000UL

struct one_callee_shared_state {
	atomic_int	in_flight;	/* cocalls in B's code */
	atomic_bool	overlap_seen;
	atomic_int	caller_count;
	/* Calls to one_callee_wait_for_other_caller(). */
	atomic_int	arrivals;
};

static void
pin_caller_to_cpu(int caller_index)
{
	cpuset_t mask;
	int cpu, n;

	allowed_cpus(&mask);

	n = 0;
	CPU_FOREACH_ISSET(cpu, &mask) {
		if (n++ == caller_index)
			break;
	}

	CPU_SETOF(cpu, &mask);
	if (cpuset_setaffinity(CPU_LEVEL_WHICH, CPU_WHICH_PID, -1,
	    sizeof(mask), &mask) != 0)
		err(EX_OSERR, "cpuset_setaffinity");
}

static void __dead2
one_callee_overlap_check_callee(void)
{
	/* The callers also use this, through the pointer in each reply. */
	static struct one_callee_shared_state state;

	struct one_callee_shared_state *msg;

	for (;;) {
		msg = &state;
		if (coaccept(NULL, &msg, sizeof(msg), &msg, sizeof(msg)) < 0)
			err(EX_OSERR, "coaccept");

		/*
		 * No syscall until the reply, because a syscall would move B's
		 * code back to TB.
		 */
		if (atomic_fetch_add(&state.in_flight, 1) != 0)
			atomic_store(&state.overlap_seen, true);

		burn_cpu(ONE_CALLEE_SERVICE_ITERATIONS);
		atomic_fetch_sub(&state.in_flight, 1);
	}
}

/*
 * Waits until the other caller reaches this round too, so that the two
 * cocalls reach B's lock at about the same time.
 *
 * If B saw two cocalls at the same time in the round before, this function
 * exits with a failure rather than wait, because one of B's callers never gets
 * a reply and so never arrives here.
 */
static void
one_callee_wait_for_other_caller(struct one_callee_shared_state *state,
    int round)
{
	atomic_fetch_add(&state->arrivals, 1);

	while (atomic_load(&state->arrivals) < 2 * round &&
	    !atomic_load(&state->overlap_seen))
		;

	/* The overlap was in the cocalls of the round before this one. */
	if (atomic_load(&state->overlap_seen))
		errx(EX_SOFTWARE,
		    "two cocalls in B's code at the same time in round %d",
		    round - 1);
}

static void
colocation_one_callee_at_a_time_child(void)
{
	struct one_callee_shared_state *state;
	void *target;
	int caller_index, round;

	if (coregister_wins(COLOCATION_ONE_CALLEE_SERVICE))
		one_callee_overlap_check_callee();	/* callee B */

	target = child_wait_for_service(COLOCATION_ONE_CALLEE_SERVICE);

	state = NULL;
	if (cocall(target, &state, sizeof(state), &state, sizeof(state)) < 0)
		err(EX_OSERR, "cocall");

	caller_index = atomic_fetch_add(&state->caller_count, 1);
	pin_caller_to_cpu(caller_index);

	for (round = 1; round <= ONE_CALLEE_ROUNDS; round++) {
		one_callee_wait_for_other_caller(state, round);

		if (cocall(target, &state, sizeof(state), &state,
		    sizeof(state)) < 0)
			err(EX_OSERR, "cocall");
	}

	/*
	 * Wait until both callers have finished their last cocall, so that no
	 * cocall is in B's code when caller 0 exits with the verdict and the
	 * test kills B.
	 */
	one_callee_wait_for_other_caller(state, ONE_CALLEE_ROUNDS + 1);

	if (caller_index == 0)
		exit(0);

	report_pid_release_then_hold(NULL);
}

/*
 * Three colocated processes share one vmspace: B is the callee (the coregister
 * winner), and A and C are callers on different CPUs, with kernel threads TA,
 * TB, and TC.  A and C each cocall B many times, and start each round
 * together.  B records whether its code ever runs for two cocalls at the same
 * time.
 *
 * Property under test: B's code runs for one cocall at a time.
 */
CHERIBSDTEST(colocation_one_callee_at_a_time,
    "Check that two cocalls never enter one callee at the same time",
    .ct_flags = CT_FLAG_SLOW,
    .ct_child_func = colocation_one_callee_at_a_time_child,
    .ct_check_skip = skip_without_parallel_cpus)
{
	run_colocated_children(3,
	    "two cocalls ran the callee at the same time");
}

#define	COLOCATION_ROUNDING_MODE_SERVICE	"colocation_rounding_mode"

static void
colocation_rounding_mode_callee(void)
{
	intcap_t buf = 0;

	if (cosetup(COSETUP_COACCEPT) != 0)
		err(EX_OSERR, "cosetup");

	if (coregister(COLOCATION_ROUNDING_MODE_SERVICE, NULL) != 0)
		err(EX_OSERR, "coregister");

	if (fesetround(FE_DOWNWARD) != 0)
		errx(EX_SOFTWARE, "fesetround");

	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	buf = fegetround();

	/* Change the mode while serving, so that the caller can see a leak. */
	if (fesetround(FE_TOWARDZERO) != 0)
		errx(EX_SOFTWARE, "fesetround");

	if (coaccept(NULL, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	errx(EX_SOFTWARE, "second coaccept returned");
}

/*
 * XXX: on arm64, the colocation_fp_status_control tests already check the
 * rounding mode, as part of FPCR.  This test is built there too, because the
 * RISC-V tests have never been run, and a test built only for RISC-V would
 * itself be untested.  The alternative is to build it only for RISC-V.
 */
CHERIBSDTEST(colocation_rounding_mode,
    "Check that a caller and a callee that set different floating-point "
    "rounding modes each keep their own across a cocall",
    .ct_child_func = colocation_rounding_mode_callee)
{
	void *target;
	intcap_t callee_mode = 0;
	int caller_mode;
	pid_t pid;

	pid = fork();
	if (pid == -1)
		cheribsdtest_failure_err("fork");

	if (pid == 0)
		cheribsdtest_coexec_child();

	target = wait_for_service(COLOCATION_ROUNDING_MODE_SERVICE, pid);

	CHERIBSDTEST_VERIFY2(fesetround(FE_UPWARD) == 0, "fesetround");
	cocall_or_fail(target, &callee_mode, sizeof(callee_mode), &callee_mode,
	    sizeof(callee_mode));
	caller_mode = fegetround();

	CHERIBSDTEST_VERIFY2(caller_mode == FE_UPWARD,
	    "the caller's rounding mode is %#x, expected %#x", caller_mode,
	    FE_UPWARD);
	CHERIBSDTEST_VERIFY2(callee_mode == FE_DOWNWARD,
	    "the callee's rounding mode is %#x, expected %#x",
	    (int)callee_mode, FE_DOWNWARD);

	cheribsdtest_success();
}

#if defined(__aarch64__)
/*
 * Tests that the cocall switcher gives the caller and the callee each
 * their own register values.
 */

#define	COLOCATION_REGISTER_TEST_SERVICE	"colocation_register_test"

static void
colocation_echo_callee(void)
{
	intcap_t buf = 0;

	if (cosetup(COSETUP_COACCEPT) != 0)
		err(EX_OSERR, "cosetup");

	if (coregister(COLOCATION_REGISTER_TEST_SERVICE, NULL) != 0)
		err(EX_OSERR, "coregister");

	for (;;) {
		if (coaccept(NULL, &buf, sizeof(buf), &buf,
		    sizeof(buf)) < 0)
			err(EX_OSERR, "coaccept");
	}
}

static void
check_same_capability(const char *name, void *want, void *got,
    const char *across)
{
	if (__builtin_cheri_equal_exact(got, want))
		return;

	cheribsdtest_failure_errx("%s changed across %s: got %#p, want %#p",
	    name, across, got, want);
}

#define	FP_MARKER_FIRST_REG	8	/* q8 */
#define	FP_MARKER_COUNT		8	/* q8-q15 */

/*
 * The value of one of q8-q15.  AAPCS requires a callee to preserve only
 * the low half (d8-d15), but the switcher saves all 128 bits.  The markers have
 * different low and high halves, so the check fails if the switcher
 * saves only d8-d15.  The worker sends these structures through
 * coaccept(), whose buffers must be aligned to a capability.
 */
struct fp_q_value {
	uint64_t	low;
	uint64_t	high;
} __aligned(16);

/* Defined in arm64/cheribsdtest_colocation_asm.S. */
ssize_t	cocall_with_fp_markers(void *target,
	    const struct fp_q_value *markers, struct fp_q_value *values);

ssize_t	cocall_with_gp_markers(void *target,
	    void * const *markers, void **values);

ssize_t	coaccept_with_fp_markers(void *cookiep,
	    const struct fp_q_value *markers, struct fp_q_value *values);

pid_t	coaccept_then_vacate_with_fp_markers(void *cookiep,
	    const struct fp_q_value *markers, struct fp_q_value *values);

ssize_t	coaccept_with_gp_markers(void *cookiep,
	    void * const *markers, void **values);

static void
build_fp_markers(struct fp_q_value markers[FP_MARKER_COUNT])
{
	int i;

	for (i = 0; i < FP_MARKER_COUNT; i++) {
		markers[i].low = 0x1000000000000000ULL + i;
		markers[i].high = 0x2000000000000000ULL + i;
	}
}

#define	GP_MARKER_FIRST_REG	19	/* c19 */
#define	GP_MARKER_COUNT		10	/* c19-c28 */

/*
 * Fill markers[] with distinct capabilities that point into marker_bytes[],
 * which must hold GP_MARKER_COUNT bytes.  The markers are tagged, so
 * the check fails if the switcher changes a tag, bounds, or
 * permissions, not only an address.
 */
static void
build_gp_markers(void *markers[GP_MARKER_COUNT], char *marker_bytes)
{
	int i;

	for (i = 0; i < GP_MARKER_COUNT; i++)
		markers[i] = &marker_bytes[i];
}

static void
check_fp_markers(const struct fp_q_value want[FP_MARKER_COUNT],
    const struct fp_q_value got[FP_MARKER_COUNT], const char *across)
{
	int i;

	for (i = 0; i < FP_MARKER_COUNT; i++) {
		if (got[i].low == want[i].low && got[i].high == want[i].high)
			continue;

		cheribsdtest_failure_errx("q%d changed across %s: got "
		    "%#lx:%016lx, want %#lx:%016lx", FP_MARKER_FIRST_REG + i,
		    across, got[i].high, got[i].low, want[i].high,
		    want[i].low);
	}
}

static void
check_scalar_marker(const char *name, unsigned long want,
    unsigned long got, const char *across)
{
	if (got == want)
		return;

	cheribsdtest_failure_errx("%s changed across %s: got %#lx, want %#lx",
	    name, across, got, want);
}

/* Sent through coaccept(), whose buffers must be aligned to a capability. */
struct fp_status_control {
	unsigned long	fpcr;
	unsigned long	fpsr;
} __aligned(16);

/*
 * Both markers are non-zero, so the check fails if the switcher zeroes
 * the registers.  The FPCR marker rounds towards plus infinity, and the
 * FPSR marker has the invalid-operation and inexact flags set.  A
 * floating-point instruction between writing the markers and reading
 * the registers back could set more FPSR flags, so the tests run none.
 */
static const struct fp_status_control fp_status_control_markers = {
	.fpcr = 0x00400000,
	.fpsr = 0x11,
};

static void
write_fp_status_control(const struct fp_status_control *fpsc)
{
	__asm__ __volatile__ (
	    "msr fpcr, %0\n\t"
	    "msr fpsr, %1"
	    : : "r" (fpsc->fpcr), "r" (fpsc->fpsr));
}

static void
read_fp_status_control(struct fp_status_control *fpsc)
{
	__asm__ __volatile__ (
	    "mrs %0, fpcr\n\t"
	    "mrs %1, fpsr"
	    : "=r" (fpsc->fpcr), "=r" (fpsc->fpsr));
}

/*
 * A switcher that strips tags passes the check unless the markers are
 * tagged.
 */
static void
check_gp_markers(void * const want[GP_MARKER_COUNT],
    void * const got[GP_MARKER_COUNT], const char *across)
{
	int i;

	for (i = 0; i < GP_MARKER_COUNT; i++) {
		if (!cheri_gettag(want[i]))
			cheribsdtest_failure_errx("marker for c%d is untagged",
			    GP_MARKER_FIRST_REG + i);

		if (__builtin_cheri_equal_exact(got[i], want[i]))
			continue;

		cheribsdtest_failure_errx("c%d changed across %s: got %#p, "
		    "want %#p", GP_MARKER_FIRST_REG + i, across, got[i],
		    want[i]);
	}
}

/*
 * The worker's reply: the markers and the values of c19-c28 after the
 * coaccept.  A coexec child can report only through its exit status, so the
 * worker sends both to the test, which does the check and names any register
 * that changed.  The test cannot build the markers itself, because they point
 * into the worker's stack.
 */
struct c19_c28_response {
	void	*markers[GP_MARKER_COUNT];
	void	*values[GP_MARKER_COUNT];
};

/*
 * The registers are set and read in assembly, so that the compiler cannot
 * save and restore them around the coaccept.  Unlike the c19-c28 worker,
 * this one sends back only the values it read: the markers are fixed
 * numbers, so the test builds its own copy.
 */
static void
colocation_q8_q15_callee(void)
{
	intcap_t recv_buf = 0;
	struct fp_q_value markers[FP_MARKER_COUNT];
	struct fp_q_value values[FP_MARKER_COUNT];

	if (cosetup(COSETUP_COACCEPT) != 0)
		err(EX_OSERR, "cosetup");

	if (coregister(COLOCATION_REGISTER_TEST_SERVICE, NULL) != 0)
		err(EX_OSERR, "coregister");

	build_fp_markers(markers);

	if (coaccept_with_fp_markers(NULL, markers, values) < 0)
		err(EX_OSERR, "coaccept");

	if (coaccept(NULL, values, sizeof(values), &recv_buf,
	    sizeof(recv_buf)) < 0)
		err(EX_OSERR, "coaccept");

	errx(EX_SOFTWARE, "second coaccept returned");
}

/* Sent through coaccept(), whose buffers must be aligned to a capability. */
struct q8_q15_across_vacate_response {
	struct fp_q_value	values[FP_MARKER_COUNT];
	pid_t			real_pid;
	pid_t			observed_pid;
};

static void
colocation_q8_q15_across_vacate_callee(void)
{
	intcap_t recv_buf = 0;
	struct fp_q_value markers[FP_MARKER_COUNT];
	struct q8_q15_across_vacate_response response;

	if (cosetup(COSETUP_COACCEPT) != 0)
		err(EX_OSERR, "cosetup");

	if (coregister(COLOCATION_REGISTER_TEST_SERVICE, NULL) != 0)
		err(EX_OSERR, "coregister");

	build_fp_markers(markers);
	response.real_pid = getpid();

	response.observed_pid = coaccept_then_vacate_with_fp_markers(NULL,
	    markers, response.values);

	if (response.observed_pid < 0)
		err(EX_OSERR, "coaccept");

	if (coaccept(NULL, &response, sizeof(response), &recv_buf,
	    sizeof(recv_buf)) < 0)
		err(EX_OSERR, "coaccept");

	errx(EX_SOFTWARE, "second coaccept returned");
}

/*
 * The registers are set and read in assembly, so that the compiler cannot
 * save and restore them around the coaccept.
 */
static void
colocation_c19_c28_callee(void)
{
	intcap_t recv_buf = 0;
	struct c19_c28_response response;
	char marker_bytes[GP_MARKER_COUNT];

	if (cosetup(COSETUP_COACCEPT) != 0)
		err(EX_OSERR, "cosetup");

	if (coregister(COLOCATION_REGISTER_TEST_SERVICE, NULL) != 0)
		err(EX_OSERR, "coregister");

	build_gp_markers(response.markers, marker_bytes);

	if (coaccept_with_gp_markers(NULL, response.markers,
	    response.values) < 0)
		err(EX_OSERR, "coaccept");

	if (coaccept(NULL, &response, sizeof(response), &recv_buf,
	    sizeof(recv_buf)) < 0)
		err(EX_OSERR, "coaccept");

	errx(EX_SOFTWARE, "second coaccept returned");
}

static void
colocation_fp_status_control_callee(void)
{
	intcap_t recv_buf = 0;
	struct fp_status_control values;

	if (cosetup(COSETUP_COACCEPT) != 0)
		err(EX_OSERR, "cosetup");

	if (coregister(COLOCATION_REGISTER_TEST_SERVICE, NULL) != 0)
		err(EX_OSERR, "coregister");

	write_fp_status_control(&fp_status_control_markers);

	if (coaccept(NULL, &recv_buf, sizeof(recv_buf), &recv_buf,
	    sizeof(recv_buf)) < 0)
		err(EX_OSERR, "coaccept");

	read_fp_status_control(&values);

	if (coaccept(NULL, &values, sizeof(values), &recv_buf,
	    sizeof(recv_buf)) < 0)
		err(EX_OSERR, "coaccept");

	errx(EX_SOFTWARE, "second coaccept returned");
}

/*
 * The libc cocall() function can save and restore some of q8-q15
 * itself.  For those registers, the test passes whatever the switcher
 * does.
 */
CHERIBSDTEST(colocation_q8_q15_via_cocall,
    "Check that a caller's q8-q15 keep their values across cocall()",
    .ct_child_func = colocation_echo_callee)
{
	void *target;
	struct fp_q_value markers[FP_MARKER_COUNT];
	struct fp_q_value values[FP_MARKER_COUNT];
	pid_t pid;

	pid = fork();
	if (pid == -1)
		cheribsdtest_failure_err("Fork failed");

	if (pid == 0) {
		cheribsdtest_coexec_child();
	} else {
		target = wait_for_service(COLOCATION_REGISTER_TEST_SERVICE,
		    pid);

		build_fp_markers(markers);

		if (cocall_with_fp_markers(target, markers, values) < 0)
			cheribsdtest_failure_err("cocall");

		check_fp_markers(markers, values, "cocall");

		cheribsdtest_success();
	}
}

/*
 * Checks c19-c28 as a program sees them through libc's cocall().  In the
 * current build, cocall() saves and restores c19-c26 itself, so only c27
 * and c28 depend on the switcher.  colocation_switcher_cocall_direct checks
 * the switcher itself.
 */
CHERIBSDTEST(colocation_c19_c28_via_cocall,
    "Check that a caller's c19-c28 keep their values across libc's cocall()",
    .ct_child_func = colocation_echo_callee)
{
	void *target;
	void *markers[GP_MARKER_COUNT];
	void *values[GP_MARKER_COUNT];
	char marker_bytes[GP_MARKER_COUNT];
	pid_t pid;

	pid = fork();
	if (pid == -1)
		cheribsdtest_failure_err("Fork failed");

	if (pid == 0) {
		cheribsdtest_coexec_child();
	} else {
		target = wait_for_service(COLOCATION_REGISTER_TEST_SERVICE,
		    pid);

		build_gp_markers(markers, marker_bytes);

		if (cocall_with_gp_markers(target, markers, values) < 0)
			cheribsdtest_failure_err("cocall");

		check_gp_markers(markers, values, "cocall");

		cheribsdtest_success();
	}
}

CHERIBSDTEST(colocation_fp_status_control_via_cocall,
    "Check that a caller's FPCR and FPSR keep their values across cocall()",
    .ct_child_func = colocation_echo_callee)
{
	void *target;
	intcap_t buf = 0;
	struct fp_status_control values;
	pid_t pid;

	pid = fork();
	if (pid == -1)
		cheribsdtest_failure_err("Fork failed");

	if (pid == 0) {
		cheribsdtest_coexec_child();
	} else {
		target = wait_for_service(COLOCATION_REGISTER_TEST_SERVICE,
		    pid);

		write_fp_status_control(&fp_status_control_markers);
		cocall_or_fail(target, &buf, sizeof(buf), &buf, sizeof(buf));
		read_fp_status_control(&values);

		check_scalar_marker("FPCR", fp_status_control_markers.fpcr,
		    values.fpcr, "cocall");
		check_scalar_marker("FPSR", fp_status_control_markers.fpsr,
		    values.fpsr, "cocall");

		cheribsdtest_success();
	}
}

/*
 * The libc coaccept() function can save and restore some of q8-q15
 * itself.  For those registers, the test passes whatever the switcher
 * does.
 */
CHERIBSDTEST(colocation_q8_q15_via_coaccept,
    "Check that a callee's q8-q15 keep their values across coaccept()",
    .ct_child_func = colocation_q8_q15_callee)
{
	void *target;
	struct fp_q_value markers[FP_MARKER_COUNT];
	struct fp_q_value values[FP_MARKER_COUNT];
	intcap_t send_buf = 0;
	pid_t pid;

	pid = fork();
	if (pid == -1)
		cheribsdtest_failure_err("Fork failed");

	if (pid == 0) {
		cheribsdtest_coexec_child();
	} else {
		target = wait_for_service(COLOCATION_REGISTER_TEST_SERVICE,
		    pid);

		cocall_or_fail(target, &send_buf, sizeof(send_buf), values,
		    sizeof(values));

		build_fp_markers(markers);
		check_fp_markers(markers, values, "coaccept");

		cheribsdtest_success();
	}
}

/*
 * The test is A and the worker is B.  When B's code runs on A's thread TA,
 * a syscall moves it back to B's own thread TB, and the values in q8-q15
 * must move with it.  B loads the markers only once its code runs on TA,
 * so they can reach TB only by moving with the code.  The pid check rules
 * out a kernel that does not move the code at all: the syscall would then
 * run as A, and the markers would stay on TA.
 */
CHERIBSDTEST(colocation_q8_q15_across_vacate,
    "Check that a callee's q8-q15 move with its code when a syscall moves "
    "the code back to its own thread",
    .ct_child_func = colocation_q8_q15_across_vacate_callee)
{
	void *target;
	struct fp_q_value markers[FP_MARKER_COUNT];
	struct q8_q15_across_vacate_response response;
	intcap_t send_buf = 0;
	pid_t pid;

	pid = fork();
	if (pid == -1)
		cheribsdtest_failure_err("Fork failed");

	if (pid == 0) {
		cheribsdtest_coexec_child();
	} else {
		target = wait_for_service(COLOCATION_REGISTER_TEST_SERVICE,
		    pid);

		cocall_or_fail(target, &send_buf, sizeof(send_buf), &response,
		    sizeof(response));

		CHERIBSDTEST_VERIFY2(response.observed_pid == response.real_pid,
		    "getpid() in the worker returned %d, not its own pid %d",
		    response.observed_pid, response.real_pid);

		build_fp_markers(markers);
		check_fp_markers(markers, response.values, "the vacate");

		cheribsdtest_success();
	}
}

#define	COLOCATION_FP_AFTER_HOSTING_SERVICE	"colocation_fp_after_hosting"

/* Ends B with status 0 unless its signal context holds A's q8-q15 markers. */
static void
fp_after_hosting_handler(int sig __unused, siginfo_t *info __unused,
    void *arg)
{
	struct fp_q_value markers[FP_MARKER_COUNT];
	const mcontext_t *mc;
	__uint128_t q;
	int i;

	mc = &((const ucontext_t *)arg)->uc_mcontext;
	build_fp_markers(markers);
	for (i = 0; i < FP_MARKER_COUNT; i++) {
		q = mc->mc_fpregs.fp_q[FP_MARKER_FIRST_REG + i];
		if ((uint64_t)q == markers[i].low &&
		    (uint64_t)(q >> 64) == markers[i].high)
			_exit(EX_SOFTWARE);
	}
	_exit(0);
}

static void __dead2
fp_after_hosting_callee(void)
{
	struct sigaction sa;

	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = fp_after_hosting_handler;
	sa.sa_flags = SA_SIGINFO;
	sigemptyset(&sa.sa_mask);
	if (sigaction(SIGUSR1, &sa, NULL) != 0)
		err(EX_OSERR, "sigaction");

	signal_after_hosting_serve();
}

static void
fp_after_hosting_fault_handler(int sig __unused)
{

	_exit(0);
}

static void __dead2
fp_after_hosting_caller(void)
{
	struct fp_q_value markers[FP_MARKER_COUNT];
	volatile int *flag;
	const void *untagged;
	intcap_t buf = 0;
	void *target;

	if (signal(SIGPROT, fp_after_hosting_fault_handler) == SIG_ERR)
		err(EX_OSERR, "signal");

	target = child_wait_for_service(COLOCATION_FP_AFTER_HOSTING_SERVICE);

	/* B replies with a pointer to the test process's flag. */
	if (cocall(target, &buf, sizeof(buf), &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "cocall");
	flag = (volatile int *)buf;

	build_fp_markers(markers);
	untagged = cheri_cleartag(&buf);

	/*
	 * Tell the test process that A's code runs on TB.  Then load the
	 * markers, wait without a syscall until the test process has sent B its
	 * signal, and load through an untagged capability, which faults.  These
	 * three steps are one asm statement, so that no compiled code uses
	 * q8-q15 between them.
	 */
	*flag = 1;
	__asm__ __volatile__ (
	    "ldp q8, q9, [%0]\n\t"
	    "ldp q10, q11, [%0, #32]\n\t"
	    "ldp q12, q13, [%0, #64]\n\t"
	    "ldp q14, q15, [%0, #96]\n\t"
	    "1:\n\t"
	    "ldr w9, [%1]\n\t"
	    "cmp w9, #1\n\t"
	    "b.eq 1b\n\t"
	    "ldr x9, [%2]"
	    : : "C" (markers), "C" (flag), "C" (untagged)
	    : "x9", "cc", "v8", "v9", "v10", "v11", "v12", "v13", "v14", "v15",
	    "memory");

	errx(EX_SOFTWARE, "a load through an untagged capability succeeded");
}

static void
colocation_fp_after_hosting_child(void)
{
	if (coregister_wins(COLOCATION_FP_AFTER_HOSTING_SERVICE))
		fp_after_hosting_callee();	/* callee B */

	fp_after_hosting_caller();		/* caller A */
}

/*
 * As in colocation_signal_after_hosting, B replies to A from TB, and P sends B
 * a signal while A's code runs there.  A's code loads markers into q8-q15 and
 * then faults, which sends it home to TA.  TB then calls covacate(2) again, and
 * B's handler runs on TB before or after that call.
 *
 *	P>B
 *	P<B
 *	A>B		=> {TA->B, (A)}
 *	B@		=> {(A)}
 *	A<B		=> {TB->A}	SIGUSR1 to B
 *	A faults	=> {}
 *
 * Property under test: B's signal context holds none of A's markers in
 * q8-q15.
 */
CHERIBSDTEST(colocation_fp_after_hosting,
    "Check that a callee's signal context holds none of its caller's q8-q15 "
    "after the caller's code has faulted on the callee's thread",
    .ct_child_func = colocation_fp_after_hosting_child)
{
	signal_after_hosting_run(COLOCATION_FP_AFTER_HOSTING_SERVICE);
	cheribsdtest_success();
}

CHERIBSDTEST(colocation_c19_c28_via_coaccept,
    "Check that a callee's c19-c28 keep their values across coaccept()",
    .ct_child_func = colocation_c19_c28_callee)
{
	void *target;
	struct c19_c28_response response;
	intcap_t send_buf = 0;
	pid_t pid;

	/*
	 * Start the reply with untagged markers, which fail the check, so
	 * that only a correct reply from the worker passes.
	 */
	memset(&response, 0, sizeof(response));

	pid = fork();
	if (pid == -1)
		cheribsdtest_failure_err("Fork failed");

	if (pid == 0) {
		cheribsdtest_coexec_child();
	} else {
		target = wait_for_service(COLOCATION_REGISTER_TEST_SERVICE,
		    pid);

		cocall_or_fail(target, &send_buf, sizeof(send_buf),
		    &response, sizeof(response));

		check_gp_markers(response.markers, response.values, "coaccept");

		cheribsdtest_success();
	}
}

CHERIBSDTEST(colocation_fp_status_control_via_coaccept,
    "Check that a callee's FPCR and FPSR keep their values across coaccept()",
    .ct_child_func = colocation_fp_status_control_callee)
{
	void *target;
	intcap_t send_buf = 0;
	struct fp_status_control values;
	pid_t pid;

	pid = fork();
	if (pid == -1)
		cheribsdtest_failure_err("Fork failed");

	if (pid == 0) {
		cheribsdtest_coexec_child();
	} else {
		target = wait_for_service(COLOCATION_REGISTER_TEST_SERVICE,
		    pid);

		cocall_or_fail(target, &send_buf, sizeof(send_buf), &values,
		    sizeof(values));

		check_scalar_marker("FPCR", fp_status_control_markers.fpcr,
		    values.fpcr, "coaccept");
		check_scalar_marker("FPSR", fp_status_control_markers.fpsr,
		    values.fpsr, "coaccept");

		cheribsdtest_success();
	}
}

static void *
read_ctpidr_el0(void)
{
	void *v;

	__asm__ __volatile__ ("mrs %0, ctpidr_el0" : "=C" (v));
	return (v);
}

/*
 * The reply from register_across_coaccept_callee(): a register's value
 * before the worker entered coaccept() and after coaccept() returned.
 */
struct colocation_register_response {
	void	*before;
	void	*after;
};

/* Worker for check_register_across_coaccept(). */
static void
register_across_coaccept_callee(void *(*read_register)(void))
{
	intcap_t recv_buf = 0;
	struct colocation_register_response response;

	if (cosetup(COSETUP_COACCEPT) != 0)
		err(EX_OSERR, "cosetup");

	if (coregister(COLOCATION_REGISTER_TEST_SERVICE, NULL) != 0)
		err(EX_OSERR, "coregister");

	response.before = read_register();

	if (coaccept(NULL, &recv_buf, sizeof(recv_buf), &recv_buf,
	    sizeof(recv_buf)) < 0)
		err(EX_OSERR, "coaccept");

	response.after = read_register();

	if (coaccept(NULL, &response, sizeof(response), &recv_buf,
	    sizeof(recv_buf)) < 0)
		err(EX_OSERR, "coaccept");

	errx(EX_SOFTWARE, "second coaccept returned");
}

typedef void register_check_t(const char *name, void *want, void *got,
    const char *across);

static void
check_register_across_cocall(const char *name, void *(*read_register)(void),
    register_check_t *check)
{
	void *target;
	void *before;
	void *after;
	intcap_t buf = 0;
	pid_t pid;

	pid = fork();
	if (pid == -1)
		cheribsdtest_failure_err("Fork failed");

	if (pid == 0) {
		cheribsdtest_coexec_child();
	} else {
		target = wait_for_service(COLOCATION_REGISTER_TEST_SERVICE,
		    pid);

		before = read_register();
		cocall_or_fail(target, &buf, sizeof(buf), &buf, sizeof(buf));
		after = read_register();

		check(name, before, after, "cocall");

		cheribsdtest_success();
	}
}

static void
check_register_across_coaccept(const char *name, register_check_t *check)
{
	void *target;
	struct colocation_register_response response;
	intcap_t send_buf = 0;
	pid_t pid;

	/*
	 * Start the reply with values that fail the check, so that only a
	 * correct reply from the worker passes.
	 */
	response.before = NULL;
	response.after = &response;

	pid = fork();
	if (pid == -1)
		cheribsdtest_failure_err("Fork failed");

	if (pid == 0) {
		cheribsdtest_coexec_child();
	} else {
		target = wait_for_service(COLOCATION_REGISTER_TEST_SERVICE,
		    pid);

		cocall_or_fail(target, &send_buf, sizeof(send_buf),
		    &response, sizeof(response));

		check(name, response.before, response.after, "coaccept");

		cheribsdtest_success();
	}
}

/*
 * The CTPIDR_EL0 tests read the register before and after the call,
 * rather than loading a marker into it.  CTPIDR_EL0 is the TLS pointer,
 * and cocall() and coaccept() read thread-local variables, so a marker
 * would cause them to fault before the switcher ran.
 *
 * In c18n's purecap ABI, the TLS pointer is RCTPIDR_EL0.  The tests still
 * check it, because they run in Restricted mode, where reads of CTPIDR_EL0
 * return RCTPIDR_EL0.
 *
 * The cocall() test catches a switcher that restores the wrong value to
 * the caller.  The coaccept() test catches one that does not give the
 * callee its own value: the worker reads CTPIDR_EL0 before it waits and
 * again when coaccept() returns, and the two must match.
 */
static void
colocation_ctpidr_el0_callee(void)
{
	register_across_coaccept_callee(read_ctpidr_el0);
}

CHERIBSDTEST(colocation_ctpidr_el0_via_cocall,
    "Check that a caller's CTPIDR_EL0 keeps its value across cocall()",
    .ct_child_func = colocation_echo_callee)
{
	check_register_across_cocall("CTPIDR_EL0", read_ctpidr_el0,
	    check_same_capability);
}

CHERIBSDTEST(colocation_ctpidr_el0_via_coaccept,
    "Check that a callee's CTPIDR_EL0 keeps its value across coaccept()",
    .ct_child_func = colocation_ctpidr_el0_callee)
{
	check_register_across_coaccept("CTPIDR_EL0", check_same_capability);
}

static void *
read_csp(void)
{
	void *v;

	__asm__ __volatile__ ("mov %0, csp" : "=C" (v));
	return (v);
}

/*
 * The stack pointer tests read the register before and after the call,
 * rather than loading a marker into it, because the code in between
 * needs a working stack.  In c18n's purecap ABI, they run in Restricted
 * mode, where the stack pointer is RCSP_EL0.
 *
 * The cocall() test catches a switcher that restores the wrong stack
 * pointer to the caller.  The coaccept() test catches one that does not
 * switch to the callee's stack.
 */
static void
colocation_csp_callee(void)
{
	register_across_coaccept_callee(read_csp);
}

CHERIBSDTEST(colocation_csp_via_cocall,
    "Check that a caller's stack pointer keeps its value across cocall()",
    .ct_child_func = colocation_echo_callee)
{
	check_register_across_cocall("stack pointer", read_csp,
	    check_same_capability);
}

CHERIBSDTEST(colocation_csp_via_coaccept,
    "Check that a callee's stack pointer keeps its value across coaccept()",
    .ct_child_func = colocation_csp_callee)
{
	check_register_across_coaccept("stack pointer", check_same_capability);
}

/*
 * Under c18n (library compartmentalisation), rtld splits a program into
 * compartments, mostly one per library, each with its own stack.  On each
 * call into a compartment, rtld finds that compartment's stack in the
 * calling thread's stack table.  In the purecap ABI, rtld keeps a pointer
 * to the table in the Executive-mode CTPIDR_EL0, which compartment code
 * cannot read.
 *
 * libcheribsdtest_dynamic is a compartment of its own, so its stack shows
 * which table the thread holds.  cheribsdtest's own stack would not: rtld
 * reads the table on a call into a compartment but not on a return to one,
 * and no call enters cheribsdtest's compartment during a test.
 *
 * check_register_across_cocall() and register_across_coaccept_callee() call
 * this function through a pointer.  By default, a call through a pointer
 * stays in the caller's compartment, so this function calls the library by
 * name.
 */
static void *
read_library_csp(void)
{
	return (cheribsdtest_dynamic_get_csp());
}

/*
 * The library's first call runs on a stack capability with the SW_VMEM
 * permission, and rtld removes that permission for later calls, so this
 * compares bounds rather than whole capabilities.
 */
static void
check_same_stack(const char *name, void *want, void *got, const char *across)
{
	if (cheri_gettag(got) && cheri_gettag(want) &&
	    cheri_getbase(got) == cheri_getbase(want) &&
	    cheri_getlen(got) == cheri_getlen(want))
		return;

	cheribsdtest_failure_errx("%s changed across %s: got %#p, want %#p",
	    name, across, got, want);
}

/*
 * The stack table tests read the library's stack before and after cocall()
 * or coaccept(), and check that it is the same.  If the thread holds
 * another process's table after cocall() or coaccept(), rtld gives the
 * library that process's stack, or a new one if that process has none.
 * Without c18n, the library runs on the stack of the code that calls it, and
 * the tests check only what the stack pointer tests check.
 *
 * The cocall() test catches a switcher that does not restore the caller's
 * stack table.  The coaccept() test catches one that does not give the
 * callee its own.
 */
static void
colocation_stack_table_callee(void)
{
	register_across_coaccept_callee(read_library_csp);
}

CHERIBSDTEST(colocation_stack_table_via_cocall,
    "Check that a caller keeps its own c18n stack table across cocall()",
    .ct_child_func = colocation_echo_callee)
{
	check_register_across_cocall("library stack", read_library_csp,
	    check_same_stack);
}

CHERIBSDTEST(colocation_stack_table_via_coaccept,
    "Check that a callee keeps its own c18n stack table across coaccept()",
    .ct_child_func = colocation_stack_table_callee)
{
	check_register_across_coaccept("library stack", check_same_stack);
}

/*
 * Tests that enter the switcher with no C code between loading the
 * markers and reading the registers back.  A libc wrapper that keeps a
 * register in its own frame hides a switcher bug in that register.
 */

/*
 * The registers the direct tests check.  The stack pointer and the link
 * register are left out because the helper needs them for itself.
 */
struct switcher_regset {
	void			*gp[GP_MARKER_COUNT];
	struct fp_q_value	fp[FP_MARKER_COUNT];
	uint64_t		fpcr;
	uint64_t		fpsr;
	void			*ctpidr_el0;
} __aligned(16);

_Static_assert(__offsetof(struct switcher_regset, gp) == REGSET_GP_OFF,
    "switcher_regset.gp offset must match REGSET_GP_OFF");

_Static_assert(__offsetof(struct switcher_regset, fp) == REGSET_FP_OFF,
    "switcher_regset.fp offset must match REGSET_FP_OFF");

_Static_assert(__offsetof(struct switcher_regset, fpcr) == REGSET_FPCR_OFF,
    "switcher_regset.fpcr offset must match REGSET_FPCR_OFF");

_Static_assert(__offsetof(struct switcher_regset, fpsr) == REGSET_FPSR_OFF,
    "switcher_regset.fpsr offset must match REGSET_FPSR_OFF");

_Static_assert(__offsetof(struct switcher_regset, ctpidr_el0) ==
    REGSET_CTPIDR_OFF,
    "switcher_regset.ctpidr_el0 offset must match REGSET_CTPIDR_OFF");

/* Defined in arm64/cheribsdtest_colocation_asm.S. */
ssize_t	enter_switcher_with_markers(void *code, void *data,
	    void *target_or_cookiep, const struct switcher_regset *markers,
	    struct switcher_regset *values, const void *outbuf);

/* One byte for each GP marker and one for the CTPIDR_EL0 marker. */
#define	SWITCHER_MARKER_BYTE_COUNT	(GP_MARKER_COUNT + 1)

static void
build_switcher_regset_markers(struct switcher_regset *markers,
    char *marker_bytes)
{
	build_gp_markers(markers->gp, marker_bytes);
	build_fp_markers(markers->fp);
	markers->fpcr = fp_status_control_markers.fpcr;
	markers->fpsr = fp_status_control_markers.fpsr;

	/*
	 * The CTPIDR_EL0 marker points to a byte that no GP marker points to,
	 * so the check fails if the switcher restores CTPIDR_EL0 from one of
	 * c19-c28, or the reverse.
	 */
	markers->ctpidr_el0 = &marker_bytes[GP_MARKER_COUNT];
}

static void
check_switcher_regset(const struct switcher_regset *want,
    const struct switcher_regset *got, const char *across)
{
	check_gp_markers(want->gp, got->gp, across);
	check_fp_markers(want->fp, got->fp, across);
	check_scalar_marker("FPCR", want->fpcr, got->fpcr, across);
	check_scalar_marker("FPSR", want->fpsr, got->fpsr, across);
	check_same_capability("CTPIDR_EL0", want->ctpidr_el0, got->ctpidr_el0,
	    across);
}

/*
 * The switcher returns EAGAIN until the callee waits in its first coaccept.
 * Retry, as libc's cocall() does.
 */
static ssize_t
cocall_with_markers(void *code, void *data, void *target,
    const struct switcher_regset *markers, struct switcher_regset *values,
    const void *outbuf)
{
	ssize_t ret;

	for (;;) {
		ret = enter_switcher_with_markers(code, data, target, markers,
		    values, outbuf);

		if (ret != -EAGAIN)
			return (ret);

		usleep(1000);
	}
}

CHERIBSDTEST(colocation_switcher_cocall_direct,
    "Check that the switcher keeps a caller's c19-c28, q8-q15, FPCR, FPSR "
    "and CTPIDR_EL0 across a cocall, with no C frame that could restore a "
    "lost value",
    .ct_child_func = colocation_echo_callee)
{
	void *target;
	void *cocall_code;
	void *cocall_data;
	struct switcher_regset markers;
	struct switcher_regset values;
	char marker_bytes[SWITCHER_MARKER_BYTE_COUNT];
	ssize_t ret;
	pid_t pid;

	pid = fork();
	if (pid == -1)
		cheribsdtest_failure_err("Fork failed");

	if (pid == 0) {
		cheribsdtest_coexec_child();
	} else {
		target = wait_for_service(COLOCATION_REGISTER_TEST_SERVICE,
		    pid);

		/*
		 * cosetup() keeps the sealed pair in variables private to
		 * libsys, so get a copy with the raw syscall.
		 */
		if (_cosetup(COSETUP_COCALL, &cocall_code, &cocall_data) != 0)
			cheribsdtest_failure_err("_cosetup");

		build_switcher_regset_markers(&markers, marker_bytes);

		ret = cocall_with_markers(cocall_code, cocall_data, target,
		    &markers, &values, NULL);

		if (ret < 0)
			cheribsdtest_failure_errc((int)-ret,
			    "cocall_with_markers");

		check_switcher_regset(&markers, &values, "direct cocall");

		cheribsdtest_success();
	}
}

#define	COLOCATION_SWITCHER_FAULT_SERVICE	"colocation_switcher_fault"

static void __dead2
colocation_switcher_cocall_fault_callee(void)
{
	intcap_t buf = 0;

	if (cosetup(COSETUP_COACCEPT) != 0)
		err(EX_OSERR, "cosetup");

	if (coregister(COLOCATION_SWITCHER_FAULT_SERVICE, NULL) != 0)
		err(EX_OSERR, "coregister");

	if (coaccept(NULL, NULL, 0, &buf, sizeof(buf)) < 0)
		err(EX_OSERR, "coaccept");

	errx(EX_SOFTWARE, "coaccept returned");
}

CHERIBSDTEST(colocation_switcher_cocall_fault,
    "Check that a cocall whose copy faults preserves the caller's "
    "c19-c28, q8-q15, FPCR, FPSR, and CTPIDR_EL0",
    .ct_child_func = colocation_switcher_cocall_fault_callee)
{
	void *target;
	void *cocall_code;
	void *cocall_data;
	struct switcher_regset markers;
	struct switcher_regset values;
	char marker_bytes[SWITCHER_MARKER_BYTE_COUNT];
	intcap_t buf = 0;
	ssize_t ret;
	pid_t pid;

	pid = fork();
	if (pid == -1)
		cheribsdtest_failure_err("fork");

	if (pid == 0)
		cheribsdtest_coexec_child();

	target = wait_for_service(COLOCATION_SWITCHER_FAULT_SERVICE, pid);

	if (_cosetup(COSETUP_COCALL, &cocall_code, &cocall_data) != 0)
		cheribsdtest_failure_err("_cosetup");

	build_switcher_regset_markers(&markers, marker_bytes);

	/* The copy's load faults on an untagged output buffer. */
	ret = cocall_with_markers(cocall_code, cocall_data, target, &markers,
	    &values, cheri_cleartag(&buf));

	/* EPROT shows that the cocall failed in its copy, not before it. */
	if (ret != -EPROT)
		cheribsdtest_failure_errx("cocall returned %zd, want %d", ret,
		    -EPROT);

	check_switcher_regset(&markers, &values, "a faulting cocall");

	cheribsdtest_success();
}

/*
 * The worker's reply: the markers and the values of the registers after the
 * coaccept.  A coexec child can report only through its exit status, so the
 * worker sends both to the test, which does the check and names any register
 * that changed.  The test cannot build the markers itself, because some of
 * them point into the worker's stack.
 */
struct switcher_coaccept_direct_response {
	struct switcher_regset	markers;
	struct switcher_regset	values;
};

static void
colocation_switcher_coaccept_direct_callee(void)
{
	intcap_t recv_buf = 0;
	struct switcher_coaccept_direct_response response;
	void *coaccept_code;
	void *coaccept_data;
	char marker_bytes[SWITCHER_MARKER_BYTE_COUNT];
	ssize_t ret;

	/*
	 * cosetup() keeps the sealed pair in variables private to libsys, so
	 * get a copy with the raw syscall.
	 */
	if (_cosetup(COSETUP_COACCEPT, &coaccept_code, &coaccept_data) != 0)
		err(EX_OSERR, "_cosetup");

	if (coregister(COLOCATION_REGISTER_TEST_SERVICE, NULL) != 0)
		err(EX_OSERR, "coregister");

	build_switcher_regset_markers(&response.markers, marker_bytes);

	ret = enter_switcher_with_markers(coaccept_code, coaccept_data, NULL,
	    &response.markers, &response.values, NULL);

	if (ret < 0)
		errc(EX_OSERR, (int)-ret, "enter_switcher_with_markers");

	if (_coaccept(coaccept_code, coaccept_data, NULL, &response,
	    sizeof(response), &recv_buf, sizeof(recv_buf)) < 0)
		err(EX_OSERR, "_coaccept");

	errx(EX_SOFTWARE, "second coaccept returned");
}

CHERIBSDTEST(colocation_switcher_coaccept_direct,
    "Check that the switcher keeps a callee's c19-c28, q8-q15, FPCR, FPSR "
    "and CTPIDR_EL0 across a coaccept, with no C frame that could restore a "
    "lost value",
    .ct_child_func = colocation_switcher_coaccept_direct_callee)
{
	void *target;
	intcap_t send_buf = 0;
	struct switcher_coaccept_direct_response response;
	pid_t pid;

	/*
	 * Start the reply with untagged markers, which fail the check, so
	 * that only a correct reply from the worker passes.
	 */
	memset(&response, 0, sizeof(response));

	pid = fork();
	if (pid == -1)
		cheribsdtest_failure_err("Fork failed");

	if (pid == 0) {
		cheribsdtest_coexec_child();
	} else {
		target = wait_for_service(COLOCATION_REGISTER_TEST_SERVICE,
		    pid);

		cocall_or_fail(target, &send_buf, sizeof(send_buf),
		    &response, sizeof(response));

		check_switcher_regset(&response.markers, &response.values,
		    "direct coaccept");

		cheribsdtest_success();
	}
}

/* The markers for q0-q7 come first, then those for q16-q31. */
#define	Q0_Q7_Q16_Q31_COUNT	24

/* Defined in arm64/cheribsdtest_colocation_asm.S. */
ssize_t	enter_switcher_with_q0_q7_q16_q31(void *code, void *data,
	    void *target_or_cookiep, const struct fp_q_value *markers,
	    struct fp_q_value *values);

/*
 * Each side starts its markers from its own value, so that a switcher that
 * gives each side back its own registers passes the check.
 */
#define	Q0_Q7_Q16_Q31_HIDDEN_CALLER_FIRST	0x3000000000000000ULL
#define	Q0_Q7_Q16_Q31_HIDDEN_CALLEE_FIRST	0x5000000000000000ULL

/*
 * Every half of every marker differs, so a value in a failure message shows
 * which side's register it came from.
 */
static void
build_q0_q7_q16_q31_markers(struct fp_q_value markers[Q0_Q7_Q16_Q31_COUNT],
    uint64_t first)
{
	int i;

	for (i = 0; i < Q0_Q7_Q16_Q31_COUNT; i++) {
		markers[i].low = first + 2 * i;
		markers[i].high = first + 2 * i + 1;
	}
}

/*
 * Fail if one side read either half of a marker that the other side sent
 * in the same register.  direction names the two sides.
 */
static void
check_q0_q7_q16_q31_hidden(const struct fp_q_value sent[Q0_Q7_Q16_Q31_COUNT],
    const struct fp_q_value got[Q0_Q7_Q16_Q31_COUNT], const char *direction)
{
	int i;

	for (i = 0; i < Q0_Q7_Q16_Q31_COUNT; i++) {
		if (got[i].low != sent[i].low && got[i].high != sent[i].high)
			continue;

		cheribsdtest_failure_errx("q%d passed from %s: got %#lx:%016lx",
		    i < 8 ? i : i + 8, direction, got[i].high, got[i].low);
	}
}

static void __dead2
colocation_q0_q7_q16_q31_hidden_callee(void)
{
	struct fp_q_value markers[Q0_Q7_Q16_Q31_COUNT];
	struct fp_q_value values[Q0_Q7_Q16_Q31_COUNT];
	struct fp_q_value unchecked_values[Q0_Q7_Q16_Q31_COUNT];
	void *coaccept_code;
	void *coaccept_data;
	intcap_t recv_buf = 0;
	ssize_t ret;

	/*
	 * cosetup() keeps the sealed pair in variables private to libsys, so
	 * get a copy with the raw syscall.
	 */
	if (_cosetup(COSETUP_COACCEPT, &coaccept_code, &coaccept_data) != 0)
		err(EX_OSERR, "_cosetup");

	if (coregister(COLOCATION_REGISTER_TEST_SERVICE, NULL) != 0)
		err(EX_OSERR, "coregister");

	build_q0_q7_q16_q31_markers(markers,
	    Q0_Q7_Q16_Q31_HIDDEN_CALLEE_FIRST);

	/* Wait for the test's first cocall, and read what it left. */
	ret = enter_switcher_with_q0_q7_q16_q31(coaccept_code, coaccept_data,
	    NULL, markers, values);

	if (ret < 0)
		errc(EX_OSERR, (int)-ret, "enter_switcher_with_q0_q7_q16_q31");

	/*
	 * Reply to the first cocall with the markers loaded, and wait for the
	 * test's second cocall, which asks for values[].
	 */
	ret = enter_switcher_with_q0_q7_q16_q31(coaccept_code, coaccept_data,
	    NULL, markers, unchecked_values);

	if (ret < 0)
		errc(EX_OSERR, (int)-ret, "enter_switcher_with_q0_q7_q16_q31");

	if (_coaccept(coaccept_code, coaccept_data, NULL, values,
	    sizeof(values), &recv_buf, sizeof(recv_buf)) < 0)
		err(EX_OSERR, "_coaccept");

	errx(EX_SOFTWARE, "third coaccept returned");
}

/*
 * The test is A and the worker is B.  Each loads its own markers into
 * q0-q7 and q16-q31 just before it enters the switcher: A to cocall B, and
 * B to reply.  B reads the registers when A's cocall reaches it, and A
 * reads them when B's reply reaches it.  A second cocall then fetches what
 * B read.
 */
CHERIBSDTEST(colocation_q0_q7_q16_q31_hidden,
    "Check that neither side of a cocall can read the other's q0-q7 and "
    "q16-q31",
    .ct_child_func = colocation_q0_q7_q16_q31_hidden_callee)
{
	void *target;
	void *cocall_code;
	void *cocall_data;
	struct fp_q_value caller_markers[Q0_Q7_Q16_Q31_COUNT];
	struct fp_q_value callee_markers[Q0_Q7_Q16_Q31_COUNT];
	struct fp_q_value caller_values[Q0_Q7_Q16_Q31_COUNT];
	struct fp_q_value callee_values[Q0_Q7_Q16_Q31_COUNT];
	intcap_t send_buf = 0;
	ssize_t ret;
	pid_t pid;

	pid = fork();
	if (pid == -1)
		cheribsdtest_failure_err("fork");

	if (pid == 0)
		cheribsdtest_coexec_child();

	target = wait_for_service(COLOCATION_REGISTER_TEST_SERVICE, pid);

	if (_cosetup(COSETUP_COCALL, &cocall_code, &cocall_data) != 0)
		cheribsdtest_failure_err("_cosetup");

	/* Until B waits in its first coaccept, the switcher returns EAGAIN. */
	while (!is_asleep_in(pid, "covacate"))
		usleep(1000);

	build_q0_q7_q16_q31_markers(caller_markers,
	    Q0_Q7_Q16_Q31_HIDDEN_CALLER_FIRST);

	ret = enter_switcher_with_q0_q7_q16_q31(cocall_code, cocall_data,
	    target, caller_markers, caller_values);

	if (ret < 0)
		cheribsdtest_failure_errc((int)-ret,
		    "enter_switcher_with_q0_q7_q16_q31");

	cocall_or_fail(target, &send_buf, sizeof(send_buf), callee_values,
	    sizeof(callee_values));

	build_q0_q7_q16_q31_markers(callee_markers,
	    Q0_Q7_Q16_Q31_HIDDEN_CALLEE_FIRST);

	check_q0_q7_q16_q31_hidden(caller_markers, callee_values,
	    "the caller to the callee");
	check_q0_q7_q16_q31_hidden(callee_markers, caller_values,
	    "the callee to the caller");

	cheribsdtest_success();
}
#endif /* defined(__aarch64__) */
#endif

static void
exec_child_cf(void)
{
	if (!is_colocated_with_parent())
		exit (0);
	/*
	 * No output because we might be coexeced if opportunistic
	 * coexecve is enabled.
	 */
	exit(1);
}

CHERIBSDTEST(colocation_exec_child,
    "Check that we do not share a namespace with execve'd child",
    .ct_child_func = exec_child_cf)
{
	int pfd, pid;

	pid = pdfork(&pfd, 0);
	if (pid == -1)
		cheribsdtest_failure_err("Fork failed");

	if (pid == 0) {
		cheribsdtest_exec_child();
	} else {
		int res;

		waitpid(pid, &res, 0);
		if (res == 0) {
			cheribsdtest_success();
		} else if (WIFEXITED(res) && WEXITSTATUS(res) == 1) {
			/*
			 * XXX: this might happen if sysctl
			 * kern.opportunistic_coexecve=1, but that isn't
			 * the default and this doesn't currently happen
			 * if it is enabled.
			 */
			cheribsdtest_failure_errx(
			    "execved process is co-located with parent");
		} else {
			cheribsdtest_failure_errx(
			    "execved process failed with status 0x%x", res);
		}
	}
}
