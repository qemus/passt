// SPDX-License-Identifier: GPL-2.0-or-later

/* PASST - Plug A Simple Socket Transport
 *  for qemu/UNIX domain socket mode
 *
 * PASTA - Pack A Subtle Tap Abstraction
 *  for network namespace/tap device mode
 *
 * fwd.c - Port forwarding helpers
 *
 * Copyright Red Hat
 * Author: Stefano Brivio <sbrivio@redhat.com>
 * Author: David Gibson <david@gibson.dropbear.id.au>
 */

#include <assert.h>
#include <stdint.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <unistd.h>
#include <stdio.h>

#include "util.h"
#include "epoll_ctl.h"
#include "ip.h"
#include "siphash.h"
#include "inany.h"
#include "fwd.h"
#include "passt.h"
#include "lineread.h"
#include "flow_table.h"
#include "netlink.h"
#include "arp.h"
#include "ndp.h"

#define NEIGH_TABLE_SLOTS    1024
#define NEIGH_TABLE_SIZE     (NEIGH_TABLE_SLOTS / 2)
static_assert((NEIGH_TABLE_SLOTS & (NEIGH_TABLE_SLOTS - 1)) == 0,
	      "NEIGH_TABLE_SLOTS must be a power of two");

/**
 * struct neigh_table_entry - Entry in the ARP/NDP table
 * @next:	Next entry in slot or free list
 * @addr:	IP address of represented host
 * @mac:	MAC address of represented host
 * @permanent:	Entry cannot be altered or freed by notification
 */
struct neigh_table_entry {
	struct neigh_table_entry *next;
	union inany_addr addr;
	uint8_t mac[ETH_ALEN];
	bool permanent;
};

/**
 * struct neigh_table - Cache of ARP/NDP table contents
 * @entries:	Entries to be plugged into the hash slots when allocated
 * @slots:	Hash table slots
 * @free:	Linked list of unused entries
 */
struct neigh_table {
	struct neigh_table_entry entries[NEIGH_TABLE_SIZE];
	struct neigh_table_entry *slots[NEIGH_TABLE_SLOTS];
	struct neigh_table_entry *free;
};

static struct neigh_table neigh_table;

/**
 * neigh_table_slot() - Hash key to a number within the table range
 * @c:		Execution context
 * @key:	The key to be used for the hash
 *
 * Return: the resulting hash value
 */
static size_t neigh_table_slot(const struct ctx *c,
			       const union inany_addr *key)
{
	struct siphash_state st = SIPHASH_INIT(c->hash_secret);
	uint32_t i;

	siphash_feed_inany(&st, key);
	i = siphash_final(&st, sizeof(*key), 0);

	return ((size_t)i) & (NEIGH_TABLE_SIZE - 1);
}

/**
 * fwd_neigh_table_find() - Find a MAC table entry
 * @c:		Execution context
 * @addr:	Neighbour address to be used as key for the lookup
 *
 * Return: the matching entry, if found. Otherwise NULL
 */
static struct neigh_table_entry *fwd_neigh_table_find(const struct ctx *c,
						      const union inany_addr *addr)
{
	size_t slot = neigh_table_slot(c, addr);
	struct neigh_table_entry *e = neigh_table.slots[slot];

	while (e && !inany_equals(&e->addr, addr))
		e = e->next;

	return e;
}

/**
 * fwd_neigh_table_update() - Allocate or update neighbour table entry
 * @c:		Execution context
 * @addr:	IP address used to determine insertion slot and store in entry
 * @mac:	The MAC address associated with the neighbour address
 * @permanent:	Created entry cannot be altered or freed
 */
void fwd_neigh_table_update(const struct ctx *c, const union inany_addr *addr,
			    const uint8_t *mac, bool permanent)
{
	struct neigh_table *t = &neigh_table;
	struct neigh_table_entry *e;
	ssize_t slot;

	/* MAC address might change sometimes */
	e = fwd_neigh_table_find(c, addr);
	if (e) {
		if (!e->permanent)
			memcpy(e->mac, mac, ETH_ALEN);
		return;
	}

	e = t->free;
	if (!e) {
		debug("Failed to allocate neighbour table entry");
		return;
	}
	t->free = e->next;
	slot = neigh_table_slot(c, addr);
	e->next = t->slots[slot];
	t->slots[slot] = e;

	memcpy(&e->addr, addr, sizeof(*addr));
	memcpy(e->mac, mac, ETH_ALEN);
	e->permanent = permanent;

	if (!memcmp(mac, c->our_tap_mac, ETH_ALEN))
		return;

	if (inany_v4(addr))
		arp_announce(c, inany_v4(addr), e->mac);
	else
		ndp_unsolicited_na(c, &addr->a6);
}

/**
 * fwd_neigh_table_free() - Remove an entry from a slot and add it to free list
 * @c:		Execution context
 * @addr:	IP address used to find the slot for the entry
 */
void fwd_neigh_table_free(const struct ctx *c, const union inany_addr *addr)
{
	ssize_t slot = neigh_table_slot(c, addr);
	struct neigh_table *t = &neigh_table;
	struct neigh_table_entry *e, **prev;

	prev = &t->slots[slot];
	e = t->slots[slot];
	while (e && !inany_equals(&e->addr, addr)) {
		prev = &e->next;
		e = e->next;
	}

	if (!e || e->permanent)
		return;

	*prev = e->next;
	e->next = t->free;
	t->free = e;
	memset(&e->addr, 0, sizeof(*addr));
	memset(e->mac, 0, ETH_ALEN);
}

/**
 * fwd_neigh_mac_get() - Look up MAC address in the ARP/NDP table
 * @c:		Execution context
 * @addr:	Neighbour IP address used as lookup key
 * @mac:	Buffer for returned MAC address
 */
void fwd_neigh_mac_get(const struct ctx *c, const union inany_addr *addr,
		       uint8_t *mac)
{
	const struct neigh_table_entry *e = fwd_neigh_table_find(c, addr);

	if (!e) {
		union inany_addr ggw;

		if (inany_v4(addr))
			ggw = inany_from_v4(c->ip4.guest_gw);
		else
			ggw.a6 = c->ip6.guest_gw;

		e = fwd_neigh_table_find(c, &ggw);
	}

	if (e)
		memcpy(mac, e->mac, ETH_ALEN);
	else
		memcpy(mac, c->our_tap_mac, ETH_ALEN);
}

/**
 * fwd_neigh_table_init() - Initialize the neighbour table
 * @c:		Execution context
 */
void fwd_neigh_table_init(const struct ctx *c)
{
	union inany_addr mhl = inany_from_v4(c->ip4.map_host_loopback);
	union inany_addr mga = inany_from_v4(c->ip4.map_guest_addr);
	struct neigh_table *t = &neigh_table;
	struct neigh_table_entry *e;
	int i;

	memset(t, 0, sizeof(*t));

	for (i = 0; i < NEIGH_TABLE_SIZE; i++) {
		e = &t->entries[i];
		e->next = t->free;
		t->free = e;
	}

	/* Blocker entries to stop events from hosts using these addresses */
	if (!inany_is_unspecified4(&mhl))
		fwd_neigh_table_update(c, &mhl, c->our_tap_mac, true);

	if (!inany_is_unspecified4(&mga))
		fwd_neigh_table_update(c, &mga, c->our_tap_mac, true);

	mhl = *(union inany_addr *)&c->ip6.map_host_loopback;
	mga = *(union inany_addr *)&c->ip6.map_guest_addr;

	if (!inany_is_unspecified6(&mhl))
		fwd_neigh_table_update(c, &mhl, c->our_tap_mac, true);

	if (!inany_is_unspecified6(&mga))
		fwd_neigh_table_update(c, &mga, c->our_tap_mac, true);
}

/**
 * fwd_set_addr() - Add or update an address in the unified address array
 * @c:		Execution context
 * @addr:	Address to add (IPv4-mapped or IPv6)
 * @flags:	CONF_ADDR_* flags for this address
 * @prefix_len:	Prefix length in IPv6 format (96-128 for IPv4-mapped)
 *
 * Find the first existing entry of the same address family and
 * overwrite it, or create a new one if none exists
 */
void fwd_set_addr(struct ctx *c, const union inany_addr *addr,
		  uint8_t flags, int prefix_len)
{
	struct guest_addr *a;

	assert(flags);

	for_each_addr(a, c->addrs, c->addr_count, inany_af(addr))
		goto found;

	if (c->addr_count >= MAX_GUEST_ADDRS)
		return;

	a = &c->addrs[c->addr_count++];

found:
	a->addr = *addr;
	a->prefix_len = prefix_len;
	a->flags = flags;
}

/**
 * fwd_get_addr() - Get guest address entry matching criteria
 * @c:		Execution context
 * @af:		Address family (AF_INET, AF_INET6, or AF_UNSPEC for any)
 * @global:	If true, match global only; if false, match link-local only
 * @flags:	Required provenance flags (any-match), 0 for any provenance
 *
 * Return: first address entry matching criteria, or NULL
 */
const struct guest_addr *fwd_get_addr(const struct ctx *c, sa_family_t af,
				      bool global, uint8_t flags)
{
	const struct guest_addr *a;

	for_each_addr(a, c->addrs, c->addr_count, af) {
		if (inany_is_linklocal6(&a->addr) == global)
			continue;
		if (!(a->flags & flags))
			continue;
		return a;
	}

	return NULL;
}

/* Forwarding table storage, generally accessed via pointers in struct ctx */
static struct fwd_table fwd_in;
static struct fwd_table fwd_out;

static struct fwd_table fwd_in_pending;
static struct fwd_table fwd_out_pending;

/**
 * fwd_rule_init() - Initialise forwarding tables
 * @c:		Execution context
 */
void fwd_rule_init(struct ctx *c)
{
	uint32_t caps = 0;

	if (c->ifi4)
		caps |= FWD_CAP_IPV4;
	if (c->ifi6)
		caps |= FWD_CAP_IPV6;
	if (!c->no_tcp)
		caps |= FWD_CAP_TCP;
	if (!c->no_udp)
		caps |= FWD_CAP_UDP;
	if (c->mode == MODE_PASTA)
		caps |= FWD_CAP_SCAN;
	if (!c->no_bindtodevice)
		caps |= FWD_CAP_IFNAME;

	fwd_in.caps = fwd_out.caps = caps;
	fwd_in_pending.caps = fwd_out_pending.caps = caps;

	c->fwd[PIF_HOST] = &fwd_in;
	c->fwd_pending[PIF_HOST] = &fwd_in_pending;

	if (c->mode == MODE_PASTA) {
		c->fwd[PIF_SPLICE] = &fwd_out;
		c->fwd_pending[PIF_SPLICE] = &fwd_out_pending;
	}
}

/**
 * fwd_rule_match() - Does a prospective flow match a given forwarding rule?
 * @rule:	Forwarding rule
 * @ini:	Initiating side flow information
 * @proto:	Protocol to match
 *
 * Returns: true if the rule applies to the flow, false otherwise
 */
static bool fwd_rule_match(const struct fwd_rule *rule,
			   const struct flowside *ini, uint8_t proto)
{
	return rule->proto == proto &&
	       inany_matches(&ini->oaddr, fwd_rule_addr(rule)) &&
	       ini->oport >= rule->first && ini->oport <= rule->last;
}

/**
 * fwd_rule_search() - Find a rule which matches a prospective flow
 * @fwd:	Forwarding table
 * @ini:	Initiating side flow information
 * @proto:	Protocol to match
 * @hint:	Index of the rule in table, if known, otherwise FWD_NO_HINT
 *
 * Returns: first matching rule, or NULL if there is none
 */
const struct fwd_rule *fwd_rule_search(const struct fwd_table *fwd,
				       const struct flowside *ini,
				       uint8_t proto, int hint)
{
	unsigned i;

	if (hint >= 0) {
		char ostr[INANY_ADDRSTRLEN], rstr[INANY_ADDRSTRLEN];
		const struct fwd_rule *rule = &fwd->rules[hint];

		assert((unsigned)hint < fwd->count);
		if (fwd_rule_match(rule, ini, proto))
			return rule;

		debug("Incorrect rule hint: %s:%hu does not match %s:%hu-%hu",
		      inany_ntop(&ini->oaddr, ostr, sizeof(ostr)), ini->oport,
		      inany_ntop(fwd_rule_addr(rule), rstr, sizeof(rstr)),
		      rule->first, rule->last);
		return NULL;
	}

	for (i = 0; i < fwd->count; i++) {
		if (fwd_rule_match(&fwd->rules[i], ini, proto))
			return &fwd->rules[i];
	}

	return NULL;
}

/** fwd_sync_one() - Create or remove listening sockets for a forward entry
 * @c:		Execution context
 * @pif:	Interface to create listening sockets for
 * @idx:	Rule index
 * @tcp:	Bitmap of TCP ports to listen for on FWD_SCAN entries
 * @udp:	Bitmap of UDP ports to listen for on FWD_SCAN entries
 *
 * Return: 0 on success, -1 on failure
 */
static int fwd_sync_one(const struct ctx *c, uint8_t pif, unsigned idx,
			const uint8_t *tcp, const uint8_t *udp)
{
	const struct fwd_rule *rule = &c->fwd[pif]->rules[idx];
	const union inany_addr *addr = fwd_rule_addr(rule);
	int *socks = c->fwd[pif]->rulesocks[idx];
	const char *ifname = rule->ifname;
	const uint8_t *map = NULL;
	bool bound_one = false;
	unsigned port;

	assert(pif_is_socket(pif));

	if (!*ifname)
		ifname = NULL;

	if (rule->flags & FWD_SCAN) {
		if (rule->proto == IPPROTO_TCP)
			map = tcp;
		else if (rule->proto == IPPROTO_UDP)
			map = udp;
		assert(map);
	}

	for (port = rule->first; port <= rule->last; port++) {
		int fd = socks[port - rule->first];

		if (map && !bitmap_isset(map, port)) {
			/* We don't want to listen on this port */
			if (fd >= 0) {
				/* We already are, so stop */
				epoll_del(c->epollfd, fd);
				close(fd);
				socks[port - rule->first] = -1;
			}
			continue;
		}

		if (fd >= 0) /* Already listening, nothing to do */ {
			bound_one = true;
			continue;
		}

		fd = pif_listen(c, rule->proto, pif, addr, ifname, port, idx);
		if (fd < 0) {
			char astr[INANY_ADDRSTRLEN];
			int pri = LOG_WARNING;

			if (rule->flags & FWD_WEAK)
				pri = LOG_DEBUG;

			logmsg(true, false, pri,
			       "Listen failed for %s %s port %s%s%s/%u: %s",
			       pif_name(pif), ipproto_name(rule->proto),
			       inany_ntop(addr, astr, sizeof(astr)),
			       ifname ? "%" : "", ifname ? ifname : "",
			       port, strerror_(-fd));

			if (rule->flags & FWD_WEAK)
				continue;

			return -1;
		}

		socks[port - rule->first] = fd;
		bound_one = true;
	}

	if (!bound_one && !(rule->flags & FWD_SCAN)) {
		char astr[INANY_ADDRSTRLEN];

		warn("All listens failed for %s %s %s%s%s/%u-%u",
		     pif_name(pif), ipproto_name(rule->proto),
		     inany_ntop(addr, astr, sizeof(astr)),
		     ifname ? "%" : "", ifname ? ifname : "",
		     rule->first, rule->last);
		return -1;
	}

	return 0;
}

/** struct fwd_listen_args - arguments for fwd_listen_init_()
 * @c:		Execution context
 * @tcpmap:	Bitmap of TCP ports to auto-forward
 * @udpmap:	Bitmap of TCP ports to auto-forward
 * @pif:	Interface to create listening sockets for
 * @ret:	Return code
 */
struct fwd_listen_args {
	const struct ctx *c;
	const uint8_t *tcpmap, *udpmap;
	uint8_t pif;
	int ret;
};

/** fwd_listen_sync_() - Update listening sockets to match forwards
 * @arg:	struct fwd_listen_args with arguments
 *
 * Returns: zero
 */
static int fwd_listen_sync_(void *arg)
{
	struct fwd_listen_args *a = arg;
	unsigned i;

	if (a->pif == PIF_SPLICE)
		ns_enter(a->c);

	for (i = 0; i < a->c->fwd[a->pif]->count; i++) {
		a->ret = fwd_sync_one(a->c, a->pif, i, a->tcpmap, a->udpmap);
		if (a->ret < 0)
			break;
	}

	return 0;
}

/** fwd_listen_sync() - Call fwd_listen_sync_() in correct namespace
 * @c:		Execution context
 * @pif:	Interface to create listening sockets for
 * @tcp:	Scanning state for TCP
 * @udp:	Scanning state for UDP
 *
 * Return: 0 on success, -1 on failure
 */
int fwd_listen_sync(const struct ctx *c, uint8_t pif,
		    const struct fwd_scan *tcp, const struct fwd_scan *udp)
{
	struct fwd_listen_args a = {
		.c = c, .tcpmap = tcp->map, .udpmap = udp->map, .pif = pif,
	};

	if (pif == PIF_SPLICE)
		NS_CALL(fwd_listen_sync_, &a);
	else
		fwd_listen_sync_(&a);

	if (a.ret < 0) {
		err("Couldn't listen on requested ports");
		return -1;
	}

	return 0;
}

/** fwd_listen_close() - Close all listening sockets
 * @fwd:	Forwarding information
 */
void fwd_listen_close(const struct fwd_table *fwd)
{
	unsigned i;

	for (i = 0; i < fwd->count; i++) {
		const struct fwd_rule *rule = &fwd->rules[i];
		int *socks = fwd->rulesocks[i];
		unsigned port;

		for (port = rule->first; port <= rule->last; port++) {
			int *fdp = &socks[port - rule->first];
			if (*fdp >= 0) {
				close(*fdp);
				*fdp = -1;
			}
		}
	}
}

/** fwd_listen_init() - Set up listening sockets at start up
 * @c:		Execution context
 *
 * Return: 0 on success, -1 on failure
 */
int fwd_listen_init(const struct ctx *c)
{
	if (fwd_listen_sync(c, PIF_HOST, &c->tcp.scan_in, &c->udp.scan_in) < 0)
		return -1;

	if (c->mode == MODE_PASTA) {
		if (fwd_listen_sync(c, PIF_SPLICE,
				    &c->tcp.scan_out, &c->udp.scan_out) < 0)
			return -1;
	}

	return 0;
}

/**
 * fwd_listen_switch() - Switch from current to pending rules table
 * @c:		Execution context
 *
 * Return: 0 on success, -1 on failure
 */
int fwd_listen_switch(struct ctx *c)
{
	struct fwd_table *tmp[PIF_NUM_TYPES];
	unsigned i;

	/* Stop listening on the old tables */
	for (i = 0; i < PIF_NUM_TYPES; i++) {
		struct fwd_table *fwd = c->fwd[i];

		if (!fwd)
			continue;

		debug("Flushing %u %s rules", fwd->count, pif_name(i));
		fwd_listen_close(fwd);
	}

	/* Swap active and pending tables */
	static_assert(sizeof(tmp) == sizeof(c->fwd) &&
		      sizeof(tmp) == sizeof(c->fwd_pending),
		      "Temporary has wrong size");
	memcpy(&tmp, (void *)c->fwd, sizeof(tmp));
	memcpy((void *)c->fwd, (void *)c->fwd_pending, sizeof(c->fwd));
	memcpy((void *)c->fwd_pending, &tmp, sizeof(c->fwd_pending));

	/* Start listening on the new tables */
	return fwd_listen_init(c);
}

/* See enum in kernel's include/net/tcp_states.h */
#define UDP_LISTEN	0x07
#define TCP_LISTEN	0x0a

/**
 * procfs_scan_listen() - Set bits for listening TCP or UDP sockets from procfs
 * @fd:		fd for relevant /proc/net file
 * @lstate:	Code for listening state to scan for
 * @map:	Bitmap where numbers of ports in listening state will be set
 *
 * #syscalls:pasta lseek
 * #syscalls:pasta ppc64le:_llseek ppc64:_llseek arm:_llseek
 */
static void procfs_scan_listen(int fd, unsigned int lstate, uint8_t *map)
{
	struct lineread lr;
	unsigned long port;
	unsigned int state;
	char *line;

	if (fd < 0)
		return;

	if (lseek(fd, 0, SEEK_SET)) {
		warn_perror("lseek() failed on /proc/net file");
		return;
	}

	lineread_init(&lr, fd);
	if (lineread_get(&lr, &line) <= 0) { /* throw away header */
		warn("Failed to read /proc/net file");
		return;
	}

	while (lineread_get(&lr, &line) > 0) {
		/* != 2 if conversion fails */
		/* NOLINTNEXTLINE(bugprone-unchecked-string-to-number-conversion,cert-err34-c) */
		if (sscanf(line, "%*u: %*x:%lx %*x:%*x %x", &port, &state) != 2)
			continue;

		if (state != lstate)
			continue;

		bitmap_set(map, port);
	}
}

/**
 * has_scan_rules() - Does the given table have any FWD_SCAN rules?
 * @fwd:	Forwarding table
 * @proto:	Protocol to consider
 */
static bool has_scan_rules(const struct fwd_table *fwd, uint8_t proto)
{
	unsigned i;

	for (i = 0; i < fwd->count; i++) {
		if (fwd->rules[i].proto == proto &&
		    fwd->rules[i].flags & FWD_SCAN)
			return true;
	}
	return false;
}

/**
 * fwd_scan_ports_tcp() - Scan /proc to update TCP forwarding map
 * @fwd:	Forwarding table
 * @scan:	Scanning state to update
 * @exclude:	Ports to _not_ forward
 */
static void fwd_scan_ports_tcp(const struct fwd_table *fwd,
			       struct fwd_scan *scan, const uint8_t *exclude)
{
	if (!has_scan_rules(fwd, IPPROTO_TCP))
		return;

	memset(scan->map, 0, PORT_BITMAP_SIZE);
	procfs_scan_listen(scan->scan4, TCP_LISTEN, scan->map);
	procfs_scan_listen(scan->scan6, TCP_LISTEN, scan->map);
	bitmap_and_not(scan->map, PORT_BITMAP_SIZE, scan->map, exclude);
}

/**
 * fwd_scan_ports_udp() - Scan /proc to update UDP forwarding map
 * @fwd:	Forwarding table
 * @scan:	Scanning state to update
 * @tcp_scan:	Corresponding TCP scanning state
 * @exclude:	Ports to _not_ forward
 */
static void fwd_scan_ports_udp(const struct fwd_table *fwd,
			       struct fwd_scan *scan,
			       const struct fwd_scan *tcp_scan,
			       const uint8_t *exclude)
{
	if (!has_scan_rules(fwd, IPPROTO_UDP))
		return;

	memset(scan->map, 0, PORT_BITMAP_SIZE);
	procfs_scan_listen(scan->scan4, UDP_LISTEN, scan->map);
	procfs_scan_listen(scan->scan6, UDP_LISTEN, scan->map);

	/* Also forward UDP ports with the same numbers as bound TCP ports.
	 * This is useful for a handful of protocols (e.g. iperf3) where a TCP
	 * control port is used to set up transfers on a corresponding UDP
	 * port.
	 */
	procfs_scan_listen(tcp_scan->scan4, TCP_LISTEN, scan->map);
	procfs_scan_listen(tcp_scan->scan6, TCP_LISTEN, scan->map);

	bitmap_and_not(scan->map, PORT_BITMAP_SIZE, scan->map, exclude);
}

/**
 * current_listen_map() - Get bitmap of which ports we're already listening on
 * @map:	Bitmap to populate
 * @fwd:	Forwarding table to consider
 * @proto:	IP protocol to consider
 */
static void current_listen_map(uint8_t *map, const struct fwd_table *fwd,
			       uint8_t proto)
{
	unsigned i;

	memset(map, 0, PORT_BITMAP_SIZE);

	for (i = 0; i < fwd->count; i++) {
		const struct fwd_rule *rule = &fwd->rules[i];
		unsigned port;

		if (rule->proto != proto)
			continue;

		for (port = rule->first; port <= rule->last; port++) {
			if (fwd->rulesocks[i][port - rule->first] >= 0)
				bitmap_set(map, port);
		}
	}
}

/**
 * fwd_scan_ports() - Scan automatic port forwarding information
 * @c:		Execution context
 */
static void fwd_scan_ports(struct ctx *c)
{
	uint8_t excl_tcp_out[PORT_BITMAP_SIZE], excl_udp_out[PORT_BITMAP_SIZE];
	uint8_t excl_tcp_in[PORT_BITMAP_SIZE], excl_udp_in[PORT_BITMAP_SIZE];

	current_listen_map(excl_tcp_out, c->fwd[PIF_HOST], IPPROTO_TCP);
	current_listen_map(excl_tcp_in, c->fwd[PIF_SPLICE], IPPROTO_TCP);
	current_listen_map(excl_udp_out, c->fwd[PIF_HOST], IPPROTO_UDP);
	current_listen_map(excl_udp_in, c->fwd[PIF_SPLICE], IPPROTO_UDP);

	fwd_scan_ports_tcp(c->fwd[PIF_SPLICE], &c->tcp.scan_out, excl_tcp_out);
	fwd_scan_ports_tcp(c->fwd[PIF_HOST], &c->tcp.scan_in, excl_tcp_in);
	fwd_scan_ports_udp(c->fwd[PIF_SPLICE], &c->udp.scan_out,
			   &c->tcp.scan_out, excl_udp_out);
	fwd_scan_ports_udp(c->fwd[PIF_HOST], &c->udp.scan_in,
			   &c->tcp.scan_in, excl_udp_in);
}

/**
 * fwd_scan_ports_init() - Initial setup for automatic port forwarding
 * @c:		Execution context
 */
void fwd_scan_ports_init(struct ctx *c)
{
	const int flags = O_RDONLY | O_CLOEXEC;

	c->tcp.scan_in.scan4 = c->tcp.scan_in.scan6 = -1;
	c->tcp.scan_out.scan4 = c->tcp.scan_out.scan6 = -1;
	c->udp.scan_in.scan4 = c->udp.scan_in.scan6 = -1;
	c->udp.scan_out.scan4 = c->udp.scan_out.scan6 = -1;

	if (c->mode == MODE_PASTA) {
		c->tcp.scan_out.scan4 = open("/proc/net/tcp", flags);
		c->tcp.scan_out.scan6 = open("/proc/net/tcp6", flags);
		c->udp.scan_out.scan4 = open("/proc/net/udp", flags);
		c->udp.scan_out.scan6 = open("/proc/net/udp6", flags);

		c->tcp.scan_in.scan4 = open_in_ns(c, "/proc/net/tcp", flags);
		c->tcp.scan_in.scan6 = open_in_ns(c, "/proc/net/tcp6", flags);
		c->udp.scan_in.scan4 = open_in_ns(c, "/proc/net/udp", flags);
		c->udp.scan_in.scan6 = open_in_ns(c, "/proc/net/udp6", flags);

		fwd_scan_ports(c);
	}
}

/* Last time we scanned for open ports */
static struct timespec scan_ports_run;

/**
 * fwd_scan_ports_timer() - Rescan open port information when necessary
 * @c:		Execution context
 * @now:	Current (monotonic) time
 */
void fwd_scan_ports_timer(struct ctx *c, const struct timespec *now)
{
	if (c->mode != MODE_PASTA)
		return;

	if (timespec_diff_ms(now, &scan_ports_run) < FWD_PORT_SCAN_INTERVAL)
		return;

	scan_ports_run = *now;

	fwd_scan_ports(c);

	fwd_listen_sync(c, PIF_HOST, &c->tcp.scan_in, &c->udp.scan_in);
	fwd_listen_sync(c, PIF_SPLICE, &c->tcp.scan_out, &c->udp.scan_out);
}

/**
 * is_dns_flow() - Determine if flow appears to be a DNS request
 * @proto:	Protocol (IP L4 protocol number)
 * @ini:	Flow address information of the initiating side
 *
 * Return: true if the flow appears to be directed at a dns server, that is a
 *         TCP or UDP flow to port 53 (domain) or port 853 (domain-s)
 */
static bool is_dns_flow(uint8_t proto, const struct flowside *ini)
{
	return ((proto == IPPROTO_UDP) || (proto == IPPROTO_TCP)) &&
		((ini->oport == 53) || (ini->oport == 853));
}

/**
 * fwd_guest_accessible4() - Is IPv4 address guest-accessible
 * @c:		Execution context
 * @addr:	Host visible IPv4 address
 *
 * Return: true if @addr on the host is accessible to the guest without
 *         translation, false otherwise
 */
static bool fwd_guest_accessible4(const struct ctx *c,
				  const struct in_addr *addr)
{
	const struct guest_addr *a;
	const struct in_addr *a4;

	if (IN4_IS_ADDR_LOOPBACK(addr))
		return false;

	/* In socket interfaces 0.0.0.0 generally means "any" or unspecified,
	 * however on the wire it can mean "this host on this network".  Since
	 * that has a different meaning for host and guest, we can't let it
	 * through untranslated.
	 */
	if (IN4_IS_ADDR_UNSPECIFIED(addr))
		return false;

	/* For IPv4, addr_seen is initialised to addr, so is always a valid
	 * address
	 */
	a = fwd_get_addr(c, AF_INET, true, CONF_ADDR_ANY);
	a4 = a ? inany_v4(&a->addr) : NULL;
	if ((a4 && IN4_ARE_ADDR_EQUAL(addr, a4)) ||
	    IN4_ARE_ADDR_EQUAL(addr, &c->ip4.addr_seen))
		return false;

	return true;
}

/**
 * fwd_guest_accessible6() - Is IPv6 address guest-accessible
 * @c:		Execution context
 * @addr:	Host visible IPv6 address
 *
 * Return: true if @addr on the host is accessible to the guest without
 *         translation, false otherwise
 */
static bool fwd_guest_accessible6(const struct ctx *c,
				  const struct in6_addr *addr)
{
	const struct guest_addr *a;

	if (IN6_IS_ADDR_LOOPBACK(addr))
		return false;

	a = fwd_get_addr(c, AF_INET6, true, CONF_ADDR_ANY);
	if (a && IN6_ARE_ADDR_EQUAL(addr, &a->addr.a6))
		return false;

	/* For IPv6, addr_seen starts unspecified, because we don't know what LL
	 * address the guest will take until we see it.  Only check against it
	 * if it has been set to a real address.
	 */
	if (!IN6_IS_ADDR_UNSPECIFIED(&c->ip6.addr_seen) &&
	    IN6_ARE_ADDR_EQUAL(addr, &c->ip6.addr_seen))
		return false;

	return true;
}

/**
 * fwd_guest_accessible() - Is IPv[46] address guest-accessible
 * @c:		Execution context
 * @addr:	Host visible IPv[46] address
 *
 * Return: true if @addr on the host is accessible to the guest without
 *         translation, false otherwise
 */
static bool fwd_guest_accessible(const struct ctx *c,
				 const union inany_addr *addr)
{
	const struct in_addr *a4 = inany_v4(addr);

	if (a4)
		return fwd_guest_accessible4(c, a4);

	return fwd_guest_accessible6(c, &addr->a6);
}

/**
 * nat_outbound() - Apply address translation for outbound (TAP to HOST)
 * @c:		Execution context
 * @addr:	Input address (as seen on TAP interface)
 * @translated:	Output address (as seen on HOST interface)
 *
 * Only handles translations that depend *only* on the address.  Anything
 * related to specific ports or flows is handled elsewhere.
 */
static void nat_outbound(const struct ctx *c, const union inany_addr *addr,
			 union inany_addr *translated)
{
	const struct guest_addr *ga;

	if (inany_equals4(addr, &c->ip4.map_host_loopback)) {
		*translated = inany_loopback4;
	} else if (inany_equals6(addr, &c->ip6.map_host_loopback)) {
		*translated = inany_loopback6;
	} else if (inany_equals4(addr, &c->ip4.map_guest_addr)) {
		ga = fwd_get_addr(c, AF_INET, true, CONF_ADDR_ANY);
		*translated = ga ? ga->addr : inany_any4;
	} else if (inany_equals6(addr, &c->ip6.map_guest_addr)) {
		ga = fwd_get_addr(c, AF_INET6, true, CONF_ADDR_ANY);
		translated->a6 = ga ? ga->addr.a6 : in6addr_any;
	} else {
		*translated = *addr;
	}
}

/**
 * fwd_nat_from_tap() - Determine to forward a flow from the tap interface
 * @c:		Execution context
 * @proto:	Protocol (IP L4 protocol number)
 * @ini:	Flow address information of the initiating side
 * @tgt:	Flow address information on the target side (updated)
 *
 * Return: pif of the target interface to forward the flow to, PIF_NONE if the
 *         flow cannot or should not be forwarded at all.
 */
uint8_t fwd_nat_from_tap(const struct ctx *c, uint8_t proto,
			 const struct flowside *ini, struct flowside *tgt)
{
	if (is_dns_flow(proto, ini) &&
	    inany_equals4(&ini->oaddr, &c->ip4.dns_match) &&
	    !IN4_IS_ADDR_UNSPECIFIED(&c->ip4.dns_host))
		tgt->eaddr = inany_from_v4(c->ip4.dns_host);
	else if (is_dns_flow(proto, ini) &&
		 inany_equals6(&ini->oaddr, &c->ip6.dns_match) &&
		 !IN6_IS_ADDR_UNSPECIFIED(&c->ip6.dns_host))
		tgt->eaddr.a6 = c->ip6.dns_host;
	else
		nat_outbound(c, &ini->oaddr, &tgt->eaddr);

	tgt->eport = ini->oport;

	/* The relevant addr_out controls the host side source address.  This
	 * may be unspecified, which allows the kernel to pick an address.
	 */
	if (inany_v4(&tgt->eaddr))
		tgt->oaddr = inany_from_v4(c->ip4.addr_out);
	else
		tgt->oaddr.a6 = c->ip6.addr_out;

	/* Let the kernel pick a host side source port */
	tgt->oport = 0;
	if (proto == IPPROTO_UDP) {
		/* But for UDP we preserve the source port */
		tgt->oport = ini->eport;
	}

	return PIF_HOST;
}

/**
 * fwd_nat_from_splice() - Determine to forward a flow from the splice interface
 * @rule:	Forwarding rule to apply
 * @proto:	Protocol (IP L4 protocol number)
 * @ini:	Flow address information of the initiating side
 * @tgt:	Flow address information on the target side (updated)
 *
 * Return: pif of the target interface to forward the flow to, PIF_NONE if the
 *         flow cannot or should not be forwarded at all.
 */
uint8_t fwd_nat_from_splice(const struct fwd_rule *rule, uint8_t proto,
			    const struct flowside *ini, struct flowside *tgt)
{
	if (!inany_is_loopback(&ini->eaddr) ||
	    !inany_is_loopback(&ini->oaddr)) {
		char estr[INANY_ADDRSTRLEN], fstr[INANY_ADDRSTRLEN];

		debug("Non loopback address on %s: [%s]:%hu -> [%s]:%hu",
		      pif_name(PIF_SPLICE),
		      inany_ntop(&ini->eaddr, estr, sizeof(estr)), ini->eport,
		      inany_ntop(&ini->oaddr, fstr, sizeof(fstr)), ini->oport);
		return PIF_NONE;
	}

	/* Preserve the src & dest (loopback) addresses */
	tgt->oaddr = ini->eaddr;
	tgt->eaddr = ini->oaddr;

	/* Let the kernel pick a host side source port */
	tgt->oport = 0;
	if (proto == IPPROTO_UDP)
		/* But for UDP preserve the source port */
		tgt->oport = ini->eport;

	tgt->eport = rule->to + (ini->oport - rule->first);

	return PIF_HOST;
}

/**
 * nat_inbound() - Apply address translation for inbound (HOST to TAP)
 * @c:		Execution context
 * @addr:	Input address (as seen on HOST interface)
 * @translated:	Output address (as seen on TAP interface)
 *
 * Return: true on success, false if it couldn't translate the address
 *
 * Only handles translations that depend *only* on the address.  Anything
 * related to specific ports or flows is handled elsewhere.
 */
bool nat_inbound(const struct ctx *c, const union inany_addr *addr,
		 union inany_addr *translated)
{
	if (!IN4_IS_ADDR_UNSPECIFIED(&c->ip4.map_host_loopback) &&
	    inany_equals4(addr, &in4addr_loopback)) {
		/* Specifically 127.0.0.1, not 127.0.0.0/8 */
		*translated = inany_from_v4(c->ip4.map_host_loopback);
	} else if (!IN6_IS_ADDR_UNSPECIFIED(&c->ip6.map_host_loopback) &&
		   inany_equals6(addr, &in6addr_loopback)) {
		translated->a6 = c->ip6.map_host_loopback;
	} else {
		const struct guest_addr *ga4, *ga6;

		ga4 = fwd_get_addr(c, AF_INET, true, CONF_ADDR_ANY);
		ga6 = fwd_get_addr(c, AF_INET6, true, CONF_ADDR_ANY);

		if (!IN4_IS_ADDR_UNSPECIFIED(&c->ip4.map_guest_addr) &&
		    ga4 && inany_equals(addr, &ga4->addr)) {
			*translated = inany_from_v4(c->ip4.map_guest_addr);
		} else if (!IN6_IS_ADDR_UNSPECIFIED(&c->ip6.map_guest_addr) &&
			   ga6 && inany_equals(addr, &ga6->addr)) {
			translated->a6 = c->ip6.map_guest_addr;
		} else if (fwd_guest_accessible(c, addr)) {
			*translated = *addr;
		} else {
			return false;
		}
	}

	return true;
}

/**
 * fwd_default_guest_addr() - Get appropriate guest address to send to
 * @c:		Execution context
 * @template:	Address to match IP version and scope of
 *
 * Return: the address of the guest, which best matches the IP version and scope
 *         of @template
 */
static union inany_addr fwd_default_guest_addr(const struct ctx *c,
					       const union inany_addr *template)
{
	if (inany_v4(template))
		return inany_from_v4(c->ip4.addr_seen);
	if (inany_is_linklocal6(template))
		return inany_from_v6(c->ip6.addr_ll_seen);
	return inany_from_v6(c->ip6.addr_seen);
}

/**
 * fwd_nat_from_host() - Determine to forward a flow from the host interface
 * @c:		Execution context
 * @rule:	Forwarding rule to apply
 * @proto:	Protocol (IP L4 protocol number)
 * @ini:	Flow address information of the initiating side
 * @tgt:	Flow address information on the target side (updated)
 *
 * Return: pif of the target interface to forward the flow to, PIF_NONE if the
 *         flow cannot or should not be forwarded at all.
 */
uint8_t fwd_nat_from_host(const struct ctx *c,
			  const struct fwd_rule *rule, uint8_t proto,
			  const struct flowside *ini, struct flowside *tgt)
{
	/* DNAPT: Common for splice and non-spliced where possible */
	tgt->eport = rule->to + (ini->oport - rule->first);
	if (!inany_is_unspecified(&rule->taddr))
		tgt->eaddr = rule->taddr;
	else if (inany_is_multicast(&ini->oaddr) ||
		 (c->host_lo_to_ns_lo && inany_is_loopback(&ini->oaddr)))
		tgt->eaddr = ini->oaddr;

	/* TODO: Allow splicing with specified target address */
	if (!c->no_splice && inany_is_unspecified(&rule->taddr) &&
	    inany_is_loopback(&ini->eaddr) &&
	    (proto == IPPROTO_TCP || proto == IPPROTO_UDP)) {
		/* spliceable */

		/* The traffic will go over the guest's 'lo' interface, but by
		 * default use its external address, so we don't inadvertently
		 * expose services that listen only on the guest's loopback
		 * address.  That can be overridden by --host-lo-to-ns-lo which
		 * will instead forward to the loopback address in the guest.
		 *
		 * In either case, let the kernel pick the source address to
		 * match.
		 */

		/* SNAT: (implicit) let the kernel pick source addr/port */
		if (inany_v4(&ini->eaddr))
			tgt->oaddr = inany_any4;
		else
			tgt->oaddr = inany_any6;

		tgt->oport = 0;
		if (proto == IPPROTO_UDP)
			/* But for UDP preserve the source port */
			tgt->oport = ini->eport;

		/* Use guest address as destination, if otherwise unspecified */
		if (inany_is_unspecified(&tgt->eaddr))
			tgt->eaddr = fwd_default_guest_addr(c, &tgt->oaddr);
		return PIF_SPLICE;
	}

	if (c->splice_only)
		return PIF_NONE;

	/* SNAT: translate source address if necessary */
	if (!nat_inbound(c, &ini->eaddr, &tgt->oaddr)) {
		if (inany_v4(&ini->eaddr)) {
			if (IN4_IS_ADDR_UNSPECIFIED(&c->ip4.our_tap_addr))
				/* No source address we can use */
				return PIF_NONE;
			tgt->oaddr = inany_from_v4(c->ip4.our_tap_addr);
		} else {
			if (inany_is_linklocal6(&tgt->eaddr) ||
			    IN6_IS_ADDR_UNSPECIFIED(&c->ip6.our_tap_addr))
				tgt->oaddr.a6 = c->ip6.our_tap_ll;
			else
				tgt->oaddr.a6 = c->ip6.our_tap_addr;
		}
	}
	tgt->oport = ini->eport;

	/* Use guest address as destination, if otherwise unspecified */
	if (inany_is_unspecified(&tgt->eaddr))
		tgt->eaddr = fwd_default_guest_addr(c, &tgt->oaddr);

	return PIF_TAP;
}
