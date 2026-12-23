// SPDX-License-Identifier: GPL-2.0-or-later

/* PASST - Plug A Simple Socket Transport
 *  for qemu/UNIX domain socket mode
 *
 * PASTA - Pack A Subtle Tap Abstraction
 *  for network namespace/tap device mode
 *
 * pasta.c - pasta (namespace) specific implementations
 *
 * Copyright (c) 2020-2021 Red Hat GmbH
 * Author: Stefano Brivio <sbrivio@redhat.com>
 *
 * #syscalls:pasta clone waitid exit exit_group rt_sigprocmask
 * #syscalls:pasta rt_sigreturn|sigreturn
 * #syscalls:pasta arm:sigreturn ppc64:sigreturn s390x:sigreturn i686:sigreturn
 */

#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <libgen.h>
#include <limits.h>
#include <stdlib.h>
#include <stdbool.h>
#include <stdint.h>
#include <unistd.h>
#include <syslog.h>
#include <sys/inotify.h>
#include <sys/mount.h>
#include <sys/timerfd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <signal.h>
#include <dirent.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <net/ethernet.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <linux/magic.h>

#include "util.h"
#include "passt.h"
#include "pasta.h"
#include "netlink.h"
#include "log.h"
#include "epoll_ctl.h"

#define HOSTNAME_PREFIX		"pasta-"

/* PID of child, in case we created a namespace */
int pasta_child_pid;

/**
 * pasta_exit_child() - Exit with status matching a waited child
 * @info:	siginfo_t filled by waitid(), si_pid must be non-zero
 */
static void pasta_exit_child(const siginfo_t *info)
{
	if (info->si_code == CLD_EXITED)
		passt_exit(info->si_status);

	/* If killed by a signal, si_status is the number.
	 * Follow common shell convention of returning it + 128.
	 */
	passt_exit(info->si_status + 128);
}

/**
 * pasta_child_handler() - Exit once shell exits (if we started it), reap clones
 * @signal:	 Signal number; this handler deals with SIGCHLD only
 */
void pasta_child_handler(int signal)
{
	int errno_save = errno;
	siginfo_t infop;

	if (signal != SIGCHLD)
		return;

	if (pasta_child_pid &&
	    !waitid(P_PID, pasta_child_pid, &infop, WEXITED | WNOHANG)) {
		if (infop.si_pid == pasta_child_pid)
			pasta_exit_child(&infop);
	}

	waitid(P_ALL, 0, NULL, WEXITED | WNOHANG);
	waitid(P_ALL, 0, NULL, WEXITED | WNOHANG);

	errno = errno_save;
}

/**
 * pasta_wait_for_ns() - Busy loop until we can enter the target namespace
 * @arg:	Execution context
 *
 * Return: 0
 */
static int pasta_wait_for_ns(void *arg)
{
	struct ctx *c = (struct ctx *)arg;
	int flags = O_RDONLY | O_CLOEXEC;
	char ns[PATH_MAX];

	if (snprintf_check(ns, PATH_MAX, "/proc/%i/ns/net", pasta_child_pid))
		die_perror("Can't build netns path");

	do {
		while ((c->pasta_netns_fd = open(ns, flags)) < 0) {
			if (errno != ENOENT)
				return 0;
		}
	} while (setns(c->pasta_netns_fd, CLONE_NEWNET) &&
		 !close(c->pasta_netns_fd));

	return 0;
}

/**
 * ns_check() - Check if we can enter configured namespaces
 * @arg:	Execution context
 *
 * Return: 0
 */
static int ns_check(void *arg)
{
	struct ctx *c = (struct ctx *)arg;

	if (setns(c->pasta_netns_fd, CLONE_NEWNET))
		c->pasta_netns_fd = -1;

	return 0;

}

/**
 * pasta_open_ns() - Open network namespace descriptors
 * @c:		Execution context
 * @netns:	network namespace path
 *
 * Return: 0 on success, negative error code otherwise
 */
void pasta_open_ns(struct ctx *c, const char *netns)
{
	int nfd = -1;

	nfd = open(netns, O_RDONLY | O_CLOEXEC);
	if (nfd < 0)
		die_perror("Couldn't open network namespace %s", netns);

	c->pasta_netns_fd = nfd;

	NS_CALL(ns_check, c);

	if (c->pasta_netns_fd < 0)
		die_perror("Couldn't switch to pasta namespaces");

	if (!c->no_netns_quit) {
		char buf[PATH_MAX] = { 0 };

		strncpy(buf, netns, PATH_MAX - 1);
		strncpy(c->netns_base, basename(buf), PATH_MAX - 1);
		strncpy(buf, netns, PATH_MAX - 1);
		strncpy(c->netns_dir, dirname(buf), PATH_MAX - 1);
	}
}

/**
 * struct pasta_spawn_cmd_arg - Argument for pasta_spawn_cmd()
 * @exe:	Executable to run
 * @argv:	Command and arguments to run
 * @ctx:	Context to read config from
 */
struct pasta_spawn_cmd_arg {
	const char *exe;
	char *const *argv;
	struct ctx *c;
};

/**
 * pasta_spawn_cmd() - Prepare new netns, start command or shell
 * @arg:	See @pasta_spawn_cmd_arg
 *
 * Return: this function never returns
 */
/* cppcheck-suppress [constParameterCallback, unmatchedSuppression] */
static int pasta_spawn_cmd(void *arg)
{
	char hostname[HOST_NAME_MAX + 1] = HOSTNAME_PREFIX;
	const struct pasta_spawn_cmd_arg *a;
	size_t conf_hostname_len;
	pid_t cmd_pid;
	sigset_t set;

	/* If the parent dies with an error, so should we */
	if (prctl(PR_SET_PDEATHSIG, SIGKILL))
		die_perror("Couldn't set PR_SET_PDEATHSIG");

	a = (const struct pasta_spawn_cmd_arg *)arg;

	/* We run in a detached mount namespace, and, unless --no-pidns was
	 * given, in a detached PID namespace: mount /proc over
	 */
	if (!a->c->no_pidns && mount("", "/proc", "proc", 0, NULL))
		warn_perror("Couldn't mount /proc");

	if (write_file("/proc/sys/net/ipv4/ping_group_range", "0 0"))
		warn("Cannot set ping_group_range, ICMP requests might fail");

	conf_hostname_len = strlen(a->c->hostname);
	if (conf_hostname_len > 0) {
		if (sethostname(a->c->hostname, conf_hostname_len))
			warn("Unable to set configured hostname");
	} else if (!gethostname(hostname + sizeof(HOSTNAME_PREFIX) - 1,
				HOST_NAME_MAX + 1 - sizeof(HOSTNAME_PREFIX)) ||
		   errno == ENAMETOOLONG) {
		hostname[HOST_NAME_MAX] = '\0';
		if (sethostname(hostname, strlen(hostname)))
			warn("Unable to set pasta-prefixed hostname");
	}

	/* Wait for the parent to be ready: see main() */
	sigemptyset(&set);
	sigaddset(&set, SIGUSR1);
	sigwaitinfo(&set, NULL);

	if (a->c->no_pidns) {
		/* Once exec()ed this process is more valuable, and easier to
		 * see and clean up.  Let us outlive our parent now.
		 */
		if (prctl(PR_SET_PDEATHSIG, 0))
			die_perror("Couldn't clear PR_SET_PDEATHSIG");

		execvp(a->exe, a->argv);
		die_perror("Failed to start command or shell");
	}

	/* Don't exec() the command directly: the kernel clears PR_SET_PDEATHSIG
	 * on credential changes during exec(). Fork the command instead, and
	 * remain as init of the PID namespace so that SIGKILL from
	 * PR_SET_PDEATHSIG tears down the entire namespace.
	 */

	cmd_pid = fork();
	if (cmd_pid < 0)
		die_perror("Failed to fork command");

	if (!cmd_pid) {
		execvp(a->exe, a->argv);
		die_perror("Failed to start command or shell");
	}

	/* Reap any child, not just cmd_pid */
	for (;;) {
		siginfo_t info;

		if (waitid(P_ALL, 0, &info, WEXITED) < 0) {
			if (errno == EINTR)
				continue;
			die_perror("waitid");
		}

		if (info.si_pid == cmd_pid)
			pasta_exit_child(&info);
	}
}

/**
 * pasta_start_ns() - Fork command in new namespace if target ns is not given
 * @c:		Execution context
 * @argc:	Number of arguments for spawned command
 * @argv:	Command to spawn and arguments
 */
void pasta_start_ns(struct ctx *c, int argc, char *argv[])
{
	int flags = CLONE_NEWIPC | CLONE_NEWNET | CLONE_NEWUTS | CLONE_NEWNS;
	char ns_fn_stack[NS_FN_STACK_SIZE]
	__attribute__ ((aligned(__alignof__(max_align_t))));
	struct pasta_spawn_cmd_arg arg = {
		.exe = argv[0],
		.argv = argv,
		.c = c,
	};
	char *sh_argv[] = { NULL, NULL };
	char sh_arg0[PATH_MAX + 1];
	sigset_t set;

	c->foreground = 1;
	if (!c->debug)
		c->quiet = 1;

	if (argc == 0) {
		arg.exe = getenv("SHELL");
		if (!arg.exe)
			arg.exe = "/bin/sh";

		if ((size_t)snprintf(sh_arg0, sizeof(sh_arg0),
				     "-%s", arg.exe) >= sizeof(sh_arg0))
			die("$SHELL is too long (%zu bytes)", strlen(arg.exe));

		sh_argv[0] = sh_arg0;
		arg.argv = sh_argv;
	}

	/* Block SIGUSR1 in child, we queue it in main() when we're ready */
	sigemptyset(&set);
	sigaddset(&set, SIGUSR1);
	sigprocmask(SIG_BLOCK, &set, NULL);

	if (!c->no_pidns)
		flags |= CLONE_NEWPID;

	pasta_child_pid = do_clone(pasta_spawn_cmd, ns_fn_stack,
				   sizeof(ns_fn_stack), flags | SIGCHLD,
				   (void *)&arg);

	if (pasta_child_pid == -1)
		die_perror("Failed to clone process with detached namespaces");

	NS_CALL(pasta_wait_for_ns, c);
	if (c->pasta_netns_fd < 0)
		die_perror("Failed to join network namespace");
}

/**
 * pasta_conf_addrs() - Configure addresses for one address family in namespace
 * @c:		Execution context
 * @af:		Address family (AF_INET or AF_INET6)
 * @ifi:	Host interface index for this address family
 * @no_copy:	If true, set configured address; if false, copy from host
 *
 * Return: 0 on success, negative error code on failure
 */
static int pasta_conf_addrs(const struct ctx *c, sa_family_t af, int ifi,
			    bool no_copy)
{
	const struct guest_addr *a;
	int rc = 0;

	if (!ifi)
		return 0;

	if (!no_copy)
		return nl_addr_dup(nl_sock, ifi, nl_sock_ns, c->pasta_ifi, af);

	for_each_addr(a, c->addrs, c->addr_count, af) {
		if (af == AF_INET) {
			const struct in_addr *a4;
			int plen = 0;

			a4 = inany_prefix_v4(&a->addr, a->prefix_len, &plen);
			rc = nl_addr_set(nl_sock_ns, c->pasta_ifi, AF_INET,
					 a4, plen);
		} else {
			rc = nl_addr_set(nl_sock_ns, c->pasta_ifi, AF_INET6,
					 &a->addr.a6, a->prefix_len);
		}
		if (rc < 0)
			break;
	}

	return rc;
}

/**
 * pasta_conf_routes() - Configure routes for one address family in namespace
 * @c:		Execution context
 * @af:		Address family (AF_INET or AF_INET6)
 * @ifi:	Host interface index for this address family
 * @no_copy:	If true, set default route; if false, copy routes from host
 *
 * Return: 0 on success, negative error code on failure
 */
static int pasta_conf_routes(struct ctx *c, sa_family_t af, int ifi,
			     bool no_copy)
{
	const void *gw;

	if (af == AF_INET)
		gw = &c->ip4.guest_gw;
	else
		gw = &c->ip6.guest_gw;

	if (!ifi)
		return 0;

	if (!no_copy)
		return nl_route_dup(nl_sock, ifi, nl_sock_ns, c->pasta_ifi, af);

	return nl_route_set_def(nl_sock_ns, c->pasta_ifi, af, gw);
}

/**
 * pasta_ns_conf() - Set up loopback and tap interfaces in namespace as needed
 * @c:		Execution context
 */
void pasta_ns_conf(struct ctx *c)
{
	unsigned int flags = IFF_UP;
	int rc;

	rc = nl_link_set_flags(nl_sock_ns, 1 /* lo */, IFF_UP, IFF_UP);
	if (rc < 0)
		die("Couldn't bring up loopback interface in namespace: %s",
		    strerror_(-rc));

	if (c->splice_only)
		return;

	/* Get or set MAC in target namespace */
	if (MAC_IS_ZERO(c->guest_mac))
		nl_link_get_mac(nl_sock_ns, c->pasta_ifi, c->guest_mac);
	else
		rc = nl_link_set_mac(nl_sock_ns, c->pasta_ifi, c->guest_mac);
	if (rc < 0)
		die("Couldn't set MAC address in namespace: %s",
		    strerror_(-rc));

	proto_update_l2_buf(c->guest_mac);

	if (!c->pasta_conf_ns)
		return;

	if (c->mtu)
		nl_link_set_mtu(nl_sock_ns, c->pasta_ifi, c->mtu);

	if (c->ifi6) /* Avoid duplicate address detection on link up */
		flags |= IFF_NOARP;

	nl_link_set_flags(nl_sock_ns, c->pasta_ifi, flags, flags);

	if (c->ifi4) {
		rc = pasta_conf_addrs(c, AF_INET, c->ifi4,
				      c->ip4.no_copy_addrs);
		if (c->ifi4 == -1 && rc == -ENOTSUP) {
			warn("IPv4 not supported, disabling");
			c->ifi4 = 0;
		} else if (rc < 0) {
			die("Couldn't set IPv4 address(es) in namespace: %s",
			    strerror_(-rc));
		} else {
			rc = pasta_conf_routes(c, AF_INET, c->ifi4,
					       c->ip4.no_copy_routes);
			if (rc < 0)
				die("Couldn't set IPv4 route(s) in guest: %s",
				    strerror_(-rc));
		}
	}

	if (c->ifi6) {
		rc = nl_addr_get_ll(nl_sock_ns, c->pasta_ifi,
				    &c->ip6.addr_ll_seen);
		if (rc < 0)
			warn("Can't get LL address from namespace: %s",
			     strerror_(-rc));

		rc = nl_addr_set_ll_nodad(nl_sock_ns, c->pasta_ifi);
		if (rc < 0)
			warn("Can't set nodad for LL in namespace: %s",
			     strerror_(-rc));

		/* We dodged DAD: re-enable neighbour solicitations */
		nl_link_set_flags(nl_sock_ns, c->pasta_ifi, 0, IFF_NOARP);

		rc = pasta_conf_addrs(c, AF_INET6, c->ifi6,
				      c->ip6.no_copy_addrs);
		if (c->ifi6 == -1 && rc == -ENOTSUP) {
			warn("IPv6 not supported, disabling");
			c->ifi6 = 0;
		} else if (rc < 0) {
			die("Couldn't set IPv6 address(es) in namespace: %s",
			    strerror_(-rc));
		} else {
			rc = pasta_conf_routes(c, AF_INET6, c->ifi6,
					       c->ip6.no_copy_routes);
			if (rc < 0)
				die("Couldn't set IPv6 route(s) in guest: %s",
				    strerror_(-rc));
		}
	}
}

/**
 * pasta_netns_quit_timer() - Set up fallback timer to monitor namespace
 *
 * Return: timerfd file descriptor, negative error code on failure
 */
static int pasta_netns_quit_timer(void)
{
	int fd = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC);
	struct itimerspec it = { { 1, 0 }, { 1, 0 } }; /* one-second interval */

	if (fd == -1) {
		err_perror("Failed to create timerfd for quit timer");
		return -errno;
	}

	if (timerfd_settime(fd, 0, &it, NULL) < 0) {
		err_perror("Failed to set interval for quit timer");
		close(fd);
		return -errno;
	}

	return fd;
}

/**
 * pasta_netns_quit_init() - Watch network namespace to quit once it's gone
 * @c:		Execution context
 */
void pasta_netns_quit_init(const struct ctx *c)
{
	int flags = O_NONBLOCK | O_CLOEXEC;
	struct statfs s = { 0 };
	bool try_inotify = true;
	int fd = -1, dir_fd;
	union epoll_ref ref;

	if (c->mode != MODE_PASTA || c->no_netns_quit || !*c->netns_base)
		return;

	if ((dir_fd = open(c->netns_dir, O_CLOEXEC | O_RDONLY)) < 0)
		die("netns dir open: %s, exiting", strerror_(errno));

	if (fstatfs(dir_fd, &s)          || s.f_type == DEVPTS_SUPER_MAGIC ||
	    s.f_type == PROC_SUPER_MAGIC || s.f_type == SYSFS_MAGIC)
		try_inotify = false;

	if (try_inotify && (fd = inotify_init1(flags)) < 0)
		warn("inotify_init1(): %s, use a timer", strerror_(errno));

	if (fd >= 0 && inotify_add_watch(fd, c->netns_dir, IN_DELETE) < 0) {
		warn("inotify_add_watch(): %s, use a timer",
		     strerror_(errno));
		close(fd);
		fd = -1;
	}

	if (fd < 0) {
		if ((fd = pasta_netns_quit_timer()) < 0)
			die("Failed to set up fallback netns timer, exiting");

		ref.nsdir_fd = dir_fd;

		ref.type = EPOLL_TYPE_NSQUIT_TIMER;
	} else {
		close(dir_fd);
		ref.type = EPOLL_TYPE_NSQUIT_INOTIFY;
	}

	if (fd > FD_REF_MAX)
		die("netns monitor file number %i too big, exiting", fd);

	ref.fd = fd;

	epoll_add(c->epollfd, EPOLLIN, ref);
}

/**
 * pasta_netns_quit_inotify_handler() - Handle inotify watch, exit if ns is gone
 * @c:		Execution context
 * @inotify_fd:	inotify file descriptor with watch on namespace directory
 */
void pasta_netns_quit_inotify_handler(const struct ctx *c, int inotify_fd)
{
	char buf[sizeof(struct inotify_event) + NAME_MAX + 1]
		__attribute__ ((aligned(__alignof__(struct inotify_event))));
	const struct inotify_event *ev;
	ssize_t n;
	char *p;

	if ((n = read(inotify_fd, buf, sizeof(buf))) < (ssize_t)sizeof(*ev))
		return;

	/* cppcheck-suppress [negativeIndex, unmatchedSuppression] */
	buf[n - 1] = '\0';
	for (p = buf; p < buf + n; p += sizeof(*ev) + ev->len) {
		ev = (const struct inotify_event *)p;

		if (ev->len &&
		    !strncmp(ev->name, c->netns_base, sizeof(c->netns_base))) {
			info("Namespace %s is gone, exiting", c->netns_base);
			passt_exit(EXIT_SUCCESS);
		}
	}
}

/**
 * pasta_netns_quit_timer_handler() - Handle timer, exit if ns is gone
 * @c:		Execution context
 * @ref:	epoll reference for timer descriptor
 */
void pasta_netns_quit_timer_handler(const struct ctx *c, union epoll_ref ref)
{
	uint64_t expirations;
	ssize_t n;
	int fd;

	n = read(ref.fd, &expirations, sizeof(expirations));
	if (n < 0)
		die_perror("Namespace watch timer read() error");
	if ((size_t)n < sizeof(expirations))
		warn("Namespace watch timer: short read(): %zi", n);

	fd = openat(ref.nsdir_fd, c->netns_base, O_PATH | O_CLOEXEC);
	if (fd < 0) {
		if (errno == EACCES)	/* Expected for existing procfs entry */
			return;

		info("Namespace %s is gone, exiting", c->netns_base);
		passt_exit(EXIT_SUCCESS);
	}

	close(fd);
}
