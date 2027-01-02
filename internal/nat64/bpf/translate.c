// SPDX-License-Identifier: GPL-2.0-or-later
//
// Unlike the rest of axion, as this runs in the kernel, whose license is the GPL version 2.
//
// Translates packets between IPv6 and IPv4 (RFC 7915), in the kernel. "make nat64" compiles
// it into to4.bin and to6.bin, which the daemon carries with it.
//
// A pair of virtual interfaces connects the two sides. What is routed into one of them
// arrives at the other, where one of these two programs has changed its header. So the
// kernel does everything else as for other packets: routes, filters, fragments, and above
// all the many addresses and ports behind one: each IPv6 client gets an IPv4 address here
// that never leaves the router, and source NAT of the kernel replaces it.
//
// What is not clear is dropped. Packets are only read with functions that check the length.

#include <linux/types.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/pkt_cls.h>
#include <stddef.h>

#define SEC(name) __attribute__((section(name), used))
#define INLINE static __attribute__((always_inline)) inline
#define htons(x) ((__be16)__builtin_bswap16(x))
#define htonl(x) ((__be32)__builtin_bswap32(x))
#define ntohs htons
#define ntohl htonl

static void *(*const map_lookup)(const void *map, const void *key) = (void *)BPF_FUNC_map_lookup_elem;
static long (*const map_update)(const void *map, const void *key, const void *value, __u64 flags) = (void *)BPF_FUNC_map_update_elem;
static long (*const map_delete)(const void *map, const void *key) = (void *)BPF_FUNC_map_delete_elem;
static long (*const load)(const void *skb, __u32 off, void *to, __u32 len) = (void *)BPF_FUNC_skb_load_bytes;
static long (*const store)(void *skb, __u32 off, const void *from, __u32 len, __u64 flags) = (void *)BPF_FUNC_skb_store_bytes;
static long (*const l4_csum_replace)(void *skb, __u32 off, __u64 from, __u64 to, __u64 flags) = (void *)BPF_FUNC_l4_csum_replace;
static __s64 (*const csum_diff)(const void *from, __u32 from_size, const void *to, __u32 to_size, __u32 seed) = (void *)BPF_FUNC_csum_diff;
static long (*const change_proto)(void *skb, __be16 proto, __u64 flags) = (void *)BPF_FUNC_skb_change_proto;
static long (*const change_type)(void *skb, __u32 type) = (void *)BPF_FUNC_skb_change_type;
static long (*const adjust_room)(void *skb, __s32 diff, __u32 mode, __u64 flags) = (void *)BPF_FUNC_skb_adjust_room;
static __u64 (*const now_ns)(void) = (void *)BPF_FUNC_ktime_get_ns;
static __u32 (*const random32)(void) = (void *)BPF_FUNC_get_prandom_u32;

// Everything below is part of the interface to the daemon, see kernel.go.

// What is on the stack is written in pieces of 8 bytes only, and never in part again. Older
// kernels take anything else for an attempt to forge a pointer, unless they trust the program
// with all of their memory (PERFMON).
typedef __u64 __attribute__((may_alias)) slot;

struct address {
	union {
		__be32 word[4];
		slot half[2];
	};
};

// options are written once, before the programs are attached.
struct options {
	__be32 prefix[3]; // the first 96 bits of IPv6 addresses that stand for IPv4 ones
	__u32 first;      // IPv4 address of the first client, all in the order of the host
	__u32 count;      // how many there are before the numbers start again
	__be32 router;    // source of errors from IPv6 routers, which have no address here
	__u32 share;      // how many clients one network of 64 bits can have
};

struct client {
	__be32 address;
	__u32 seen; // seconds
};

struct host {
	struct address address;
	__u32 seen;
};

struct map {
	__u32 type, key_size, value_size, max_entries, map_flags;
};

// The daemon creates the maps, in this order.
SEC("maps") struct map options = {BPF_MAP_TYPE_ARRAY, 4, sizeof(struct options), 1, 0};
SEC("maps") struct map clients = {BPF_MAP_TYPE_HASH, sizeof(struct address), sizeof(struct client), 1, BPF_F_NO_PREALLOC};
SEC("maps") struct map hosts = {BPF_MAP_TYPE_HASH, 4, sizeof(struct host), 1, BPF_F_NO_PREALLOC};
SEC("maps") struct map next = {BPF_MAP_TYPE_ARRAY, 4, 8, 1, 0};
SEC("maps") struct map drops = {BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 4, 0};
#define CHUNK 256
SEC("maps") struct map scratch = {BPF_MAP_TYPE_PERCPU_ARRAY, 4, CHUNK, 1, 0};
// How many clients the networks of 64 bits have. The daemon takes away those it forgets.
SEC("maps") struct map networks = {BPF_MAP_TYPE_HASH, 8, 8, 1, BPF_F_NO_PREALLOC};

enum reason {
	UNSUPPORTED, // protocols, options and errors that are not translated
	FULL,        // no room for another client
	UNKNOWN,     // for a client that is not known, or has been forgotten
	CROWDED,     // no room for another client of this network
};

struct ipv4 {
	__u8 version_ihl, tos;
	__be16 length;
	__be32 id_frag;
	__u8 ttl, protocol;
	__sum16 check;
	__be32 from, to;
};

struct ipv6 {
	__be32 version_class_flow;
	__be16 length;
	__u8 next, hops;
	struct address from, to;
};

struct fragment {
	__u8 next, reserved;
	__be16 offset;
	__be32 id;
};

struct icmp {
	__u8 type, code;
	__sum16 check;
	union {
		struct {
			__u8 unused, length; // of the original packet, if something follows it (RFC 4884)
			__be16 mtu;          // IPv4
		};
		__be32 value; // IPv6
	};
};

enum {
	L3 = ETH_HLEN,
	ICMP = 1,
	TCP = 6,
	UDP = 17,
	FRAGMENT = 44,
	ICMPV6 = 58,
	DF = 0x4000,
	MF = 0x2000,
	OFFSET = 0x1fff,
	// Larger packets must not be fragmented on the way, as in IPv6. Smaller ones may be:
	// an IPv6 host need not send less than 1280 bytes, whatever the IPv4 side says.
	ALWAYS_FITS = 1260,
	MIN_MTU = 1280,
	E2BIG = 7, // the table is full
	REFRESH = 16, // seconds, so that busy clients do not write all the time
};

INLINE int drop(enum reason reason)
{
	__u32 key = reason;
	__u64 *n = map_lookup(&drops, &key);

	if (n)
		(*n)++; // of this processor only
	return TC_ACT_SHOT;
}

// fetch_add adds to a number that other processors change as well, and returns what it was.
// The compiler knows it only together with registers of 32 bits, see build/nat64/build.sh.
INLINE __u64 fetch_add(__u64 *to, __s64 n)
{
	asm volatile("%0 = atomic_fetch_add((u64 *)(%1 + 0), %0)" : "+r"(n) : "r"(to) : "memory");
	return n;
}

INLINE __sum16 fold(__u32 sum)
{
	sum = (sum & 0xffff) + (sum >> 16);
	sum = (sum & 0xffff) + (sum >> 16);
	return (__sum16)~sum;
}

INLINE __u32 seconds(void)
{
	return now_ns() / 1000000000;
}

INLINE const struct options *settings(void)
{
	__u32 zero = 0;

	return map_lookup(&options, &zero);
}

INLINE int embeds(const struct options *o, const struct address *a)
{
	return a->word[0] == o->prefix[0] && a->word[1] == o->prefix[1] && a->word[2] == o->prefix[2];
}

INLINE __u64 pair(__be32 first, __be32 second)
{
	return (__u64)second << 32 | first;
}

INLINE void embed(const struct options *o, __be32 v4, struct address *a)
{
	a->half[0] = pair(o->prefix[0], o->prefix[1]);
	a->half[1] = pair(o->prefix[2], v4);
}

// join counts a new client of a network, if there is room. It returns the number, which
// leave takes it from again.
INLINE __u64 *join(const struct options *o, const struct address *a, enum reason *reason)
{
	__u64 network = a->half[0];
	__u64 none = 0, *n = map_lookup(&networks, &network);

	*reason = FULL;
	if (!n) {
		map_update(&networks, &network, &none, BPF_NOEXIST); // or another processor was faster
		n = map_lookup(&networks, &network);
		if (!n)
			return 0;
	}
	if (fetch_add(n, 1) < o->share)
		return n;
	fetch_add(n, -1);
	*reason = CROWDED;
	return 0;
}

INLINE void leave(__u64 *n)
{
	fetch_add(n, -1);
}

// client_address returns the IPv4 address of a client, a new one if it has none.
INLINE __be32 client_address(const struct options *o, const struct address *a, enum reason *reason)
{
	struct client *known = map_lookup(&clients, a);
	__u32 zero = 0, now = seconds();
	__u64 *n, *members, c;
	struct host h = {};
	__be32 address;
	long failed;

	if (known) {
		address = known->address;
		if (now - known->seen >= REFRESH)
			known->seen = now;
		return address;
	}
	n = map_lookup(&next, &zero);
	if (!n || !o->count)
		return 0;
	members = join(o, a, reason);
	if (!members)
		return 0;
	*reason = FULL;
	// One after the other: when an address is used again, the kernel has long forgotten the
	// connections of the client that had it before.
	address = htonl(o->first + fetch_add(n, 1) % o->count);
	h.address.half[0] = a->half[0];
	h.address.half[1] = a->half[1];
	h.seen = now;
	failed = map_update(&hosts, &address, &h, BPF_NOEXIST);
	if (failed) {
		// Those who are refused must not use up the numbers.
		if (failed == -E2BIG)
			fetch_add(n, -1);
		leave(members);
		return 0;
	}
	c = pair(address, now); // struct client
	if (map_update(&clients, a, &c, BPF_NOEXIST)) {
		map_delete(&hosts, &address);
		leave(members);
		known = map_lookup(&clients, a); // another processor was faster
		return known ? known->address : 0;
	}
	return address;
}

INLINE int client_of(__be32 v4, struct address *a)
{
	struct host *h = map_lookup(&hosts, &v4);
	__u32 now;

	if (!h)
		return 0;
	now = seconds();
	if (now - h->seen >= REFRESH)
		h->seen = now;
	a->half[0] = h->address.half[0];
	a->half[1] = h->address.half[1];
	return 1;
}

// add does what csum_diff does, for single words.
INLINE __u32 add(__u64 sum, __be32 word)
{
	sum += word;
	return (sum & 0xffffffff) + (sum >> 32);
}

// pseudo_sum is what IPv6 adds to the checksum of the payload: addresses, length and protocol.
// It needs no copy of them on the stack, where there is hardly room for the headers.
INLINE __u32 pseudo_sum(const struct ipv6 *ip, __u32 length, __u32 next, __u32 seed)
{
	return add(add(csum_diff(0, 0, &ip->from, 2 * sizeof(ip->from), seed), htonl(length)), htonl(next));
}

// header4 writes a header with its checksum. fragment is the header of one in IPv6, or none.
INLINE void header4(struct ipv4 *ip, __u8 tos, __u32 length, __u8 ttl, __u8 protocol, __be32 from, __be32 to, const struct fragment *fragment)
{
	__u32 id = 0, frag = DF;
	__u64 second = ttl | (__u64)protocol << 8 | (__u64)from << 32;
	slot *part = (slot *)ip;

	if (fragment) {
		__u16 offset = ntohs(fragment->offset);

		id = ntohl(fragment->id) & 0xffff;
		frag = offset >> 3 | (offset & 1 ? MF : 0);
	} else if (length <= ALWAYS_FITS) {
		id = random32() & 0xffff;
		frag = 0;
	}
	part[0] = pair(htonl(0x45000000 | (__u32)tos << 16 | (length & 0xffff)), htonl(id << 16 | frag));
	part[1] = second;
	ip->to = to;
	part[1] = second | (__u64)fold(csum_diff(0, 0, ip, sizeof(*ip), 0)) << 16;
}

INLINE void icmp_header(struct icmp *to, __u32 type, __u32 code, __sum16 check, __be32 value)
{
	*(slot *)to = type | code << 8 | (__u64)check << 16 | (__u64)value << 32;
}

INLINE __u8 traffic_class(const struct ipv6 *ip)
{
	return ntohl(ip->version_class_flow) >> 20;
}

// header6 writes what is in front of the addresses.
INLINE void header6(struct ipv6 *ip, __u8 class, __u32 length, __u8 next, __u8 hops)
{
	*(slot *)ip = pair(htonl(6u << 28 | (__u32)class << 20), htonl((length & 0xffff) << 16 | (__u32)next << 8 | hops));
}

// What an error has in front of the packet that caused it, and that packet's header. In both
// directions the two are in one piece.
struct error4 {
	struct icmp icmp;
	struct ipv4 ip;
	__be32 payload;
};

struct error6 {
	struct icmp icmp;
	struct ipv6 ip;
	__be32 payload;
};
#define ERROR6 (offsetof(struct error6, payload) + 4) // without what fills the last slot

// error_to4 translates an error about a packet that went to a client. The source may be any
// router on the way to it.
INLINE int error_to4(struct __sk_buff *skb, const struct options *o, const struct ipv6 *ip, __u32 length)
{
	struct error6 old;
	struct error4 new __attribute__((aligned(8)));
	struct ipv4 outer __attribute__((aligned(8)));
	struct client *c;
	__be32 from = o->router, to, payload;
	__u32 sum, mtu, inner, type = 3, code;
	__be32 value = 0;
	__u8 protocol;

	if (length < ERROR6 || load(skb, L3 + sizeof(*ip), &old, ERROR6))
		return drop(UNSUPPORTED);
	switch (old.icmp.type) {
	case 1:
		code = old.icmp.code == 1 ? 10 : old.icmp.code == 4 ? 3 : 1;
		break;
	case 2:
		code = 4;
		mtu = ntohl(old.icmp.value);
		if (mtu < MIN_MTU)
			mtu = MIN_MTU;
		if (mtu > 0xffff)
			mtu = 0xffff;
		// Fragments grow by eight bytes more than other packets, and need to fit as well.
		value = htonl(mtu - sizeof(struct ipv6) - sizeof(struct fragment) + sizeof(struct ipv4));
		break;
	case 3:
		type = 11;
		code = old.icmp.code;
		break;
	case 4:
		if (old.icmp.code != 1)
			return drop(UNSUPPORTED);
		code = 2;
		break;
	default:
		return drop(UNSUPPORTED);
	}
	// The packet came from here, so it has the address of a client, and the error goes to its
	// sender. Connection tracking of the kernel then checks that there is such a connection.
	c = map_lookup(&clients, &old.ip.to);
	if (!embeds(o, &old.ip.from) || old.ip.from.word[3] != ip->to.word[3] || !c)
		return drop(UNKNOWN);
	to = c->address;
	payload = old.payload;
	switch (protocol = old.ip.next) {
	case ICMPV6:
		protocol = ICMP;
		if ((old.payload & htonl(0xff000000)) != htonl(128u << 24) && (old.payload & htonl(0xff000000)) != htonl(129u << 24))
			return drop(UNSUPPORTED);
		payload = (old.payload & htonl(0x00ffffff)) | ((old.payload & htonl(0x01000000)) ? 0 : htonl(8u << 24));
	case TCP:
	case UDP:
		break;
	default:
		return drop(UNSUPPORTED);
	}
	inner = ntohs(old.ip.length) + sizeof(struct ipv4);
	if (inner > 0xffff)
		return drop(UNSUPPORTED);
	header4(&new.ip, traffic_class(&old.ip), inner, old.ip.hops, protocol, old.ip.from.word[3], to, 0);
	*(slot *)&new.ip.to = pair(to, payload);

	// Together with its checksum, the message adds up to nothing. The rest stays as it is, so
	// only what goes and what comes counts. An error in the checksum stays one.
	icmp_header(&new.icmp, type, code, 0, value);
	sum = csum_diff(&old, ERROR6, &new, sizeof(new), 0);
	sum = csum_diff(&ip->from, 2 * sizeof(ip->from), 0, 0, sum);
	sum = add(add(sum, ~htonl(length)), ~htonl(ICMPV6));
	icmp_header(&new.icmp, type, code, fold(sum), value);

	c = map_lookup(&clients, &ip->from);
	if (c)
		from = c->address;
	length -= ERROR6 - sizeof(new);
	header4(&outer, traffic_class(ip), sizeof(outer) + length, ip->hops, ICMP, from, ip->to.word[3], 0);
	if (change_proto(skb, htons(ETH_P_IP), 0) ||
	    adjust_room(skb, (int)sizeof(new) - (int)ERROR6, BPF_ADJ_ROOM_NET, 0) ||
	    store(skb, L3, &outer, sizeof(outer), BPF_F_RECOMPUTE_CSUM) ||
	    store(skb, L3 + sizeof(outer), &new, sizeof(new), BPF_F_RECOMPUTE_CSUM))
		return drop(UNSUPPORTED);
	change_type(skb, 0 /* for this host */);
	return TC_ACT_OK;
}

SEC("program/4") int to4(struct __sk_buff *skb)
{
	const struct options *o = settings();
	enum reason reason = UNSUPPORTED;
	struct fragment frag __attribute__((aligned(8))) = {};
	struct ipv6 old;
	struct ipv4 new __attribute__((aligned(8)));
	struct icmp icmp = {};
	__u32 length, l4 = L3 + sizeof(new), check = 0;
	__be32 from;
	__u8 protocol;
	__u16 offset = 0;
	__s64 diff;

	if (!o || skb->protocol != htons(ETH_P_IPV6) || load(skb, L3, &old, sizeof(old)))
		return drop(UNSUPPORTED);
	// Nobody has such an address (RFC 6146, section 3.5). Answers to it would be translated
	// back, and go to whom the sender wants.
	if (embeds(o, &old.from))
		return drop(UNSUPPORTED);
	length = ntohs(old.length);
	if (length + sizeof(new) > 0xffff || L3 + sizeof(old) + length > skb->len || !embeds(o, &old.to))
		return drop(UNSUPPORTED);
	protocol = old.next;
	if (protocol == FRAGMENT) {
		if (length < sizeof(frag) || load(skb, L3 + sizeof(old), &frag, sizeof(frag)))
			return drop(UNSUPPORTED);
		length -= sizeof(frag);
		protocol = frag.next;
		offset = ntohs(frag.offset);
	}
	switch (protocol) {
	case TCP:
		check = offsetof(struct { __u8 before[16]; __sum16 check; }, check);
		break;
	case UDP:
		check = offsetof(struct { __u8 before[6]; __sum16 check; }, check);
		break;
	case ICMPV6:
		// Its checksum has the length of the whole packet in it, which fragments do not tell.
		if (old.next == FRAGMENT || load(skb, L3 + sizeof(old), &icmp, sizeof(icmp)))
			return drop(UNSUPPORTED);
		if (icmp.type < 128)
			return error_to4(skb, o, &old, length);
		if (icmp.type != 128 && icmp.type != 129)
			return drop(UNSUPPORTED);
		protocol = ICMP;
		check = offsetof(struct icmp, check);
		break;
	default:
		return drop(UNSUPPORTED);
	}
	from = client_address(o, &old.from, &reason);
	if (!from)
		return drop(reason);

	header4(&new, traffic_class(&old), sizeof(new) + length, old.hops, protocol, from, old.to.word[3], old.next == FRAGMENT ? &frag : 0);
	if (protocol == ICMP)
		diff = ~pseudo_sum(&old, length, ICMPV6, 0);
	else
		diff = csum_diff(&old.from, 2 * sizeof(old.from), &new.from, 2 * sizeof(new.from), 0);

	if (change_proto(skb, htons(ETH_P_IP), 0) ||
	    (old.next == FRAGMENT && adjust_room(skb, -(int)sizeof(frag), BPF_ADJ_ROOM_NET, 0)) ||
	    store(skb, L3, &new, sizeof(new), BPF_F_RECOMPUTE_CSUM))
		return drop(UNSUPPORTED);
	if (protocol == ICMP) {
		__be16 before = *(__be16 *)&icmp, after = icmp.type == 128 ? htons(8 << 8) : 0;

		after |= before & htons(0xff);
		if (l4_csum_replace(skb, l4 + check, before, after, 2) || store(skb, l4, &after, sizeof(after), 0))
			return drop(UNSUPPORTED);
	}
	// Only the first fragment has a checksum. One of zero in UDP means none, and stays.
	if (offset >> 3 == 0 &&
	    l4_csum_replace(skb, l4 + check, 0, diff, BPF_F_PSEUDO_HDR | (protocol == UDP ? BPF_F_MARK_MANGLED_0 : 0)))
		return drop(UNSUPPORTED);
	change_type(skb, 0 /* for this host */);
	return TC_ACT_OK;
}

// udp_sum computes the checksum of a packet that has none, which IPv6 does not allow.
INLINE int udp_sum(struct __sk_buff *skb, const struct ipv6 *ip, __u32 length, __sum16 *check)
{
	__u32 sum = pseudo_sum(ip, length, UDP, 0), zero = 0;
	__u64 left, *part = map_lookup(&scratch, &zero);

	if (!part)
		return -1;
	// Unrolled, as the kernel also follows a loop where a processor might by mistake, and
	// finds no end there.
#pragma clang loop unroll(full)
	for (int i = 0; i < 36; i++) { // 9 KB
		if (length < (i + 1u) * CHUNK)
			continue;
		if (load(skb, L3 + sizeof(struct ipv4) + i * CHUNK, part, CHUNK))
			return -1;
		sum = csum_diff(0, 0, part, CHUNK, sum);
	}
	if (length >= 37u * CHUNK)
		return -1;
	left = length % CHUNK;
	if (left) {
#pragma clang loop unroll(full)
		for (int j = 0; j < CHUNK / 8; j++)
			part[j] = 0;
		// It is from 1 to 255, which the kernel does not see otherwise.
		asm volatile("%0 += -1; %0 &= 255; %0 += 1" : "+r"(left));
		if (load(skb, L3 + sizeof(struct ipv4) + length - left, part, left))
			return -1;
		sum = csum_diff(0, 0, part, CHUNK, sum);
	}
	sum = fold(sum);
	*check = sum ? sum : 0xffff;
	return 0;
}

// error_to6 translates an error about a packet of a client.
INLINE int error_to6(struct __sk_buff *skb, const struct options *o, const struct ipv4 *ip, __u32 length)
{
	struct error4 old __attribute__((aligned(8)));
	struct error6 new __attribute__((aligned(8)));
	struct ipv6 outer;
	__u32 sum, mtu, type = 1, code = 0;
	__be32 value = 0, payload;

	if (length < sizeof(old) || load(skb, L3 + sizeof(*ip), &old, sizeof(old)) || old.ip.version_ihl != 0x45 ||
	    ntohl(old.ip.id_frag) & (MF | OFFSET))
		return drop(UNSUPPORTED);
	switch (old.icmp.type) {
	case 3:
		switch (old.icmp.code) {
		case 0: case 1: case 5: case 6: case 7: case 8: case 11: case 12:
			break;
		case 2: // the protocol, which is the next header there
			type = 4;
			code = 1;
			value = htonl(offsetof(struct ipv6, next));
			break;
		case 3:
			code = 4;
			break;
		case 4:
			type = 2;
			mtu = ntohs(old.icmp.mtu) + sizeof(struct ipv6) - sizeof(struct ipv4);
			value = htonl(mtu < MIN_MTU ? MIN_MTU : mtu);
			break;
		case 9: case 10: case 13: case 15:
			code = 1;
			break;
		default:
			return drop(UNSUPPORTED);
		}
		break;
	case 11:
		type = 3;
		code = old.icmp.code;
		break;
	default:
		return drop(UNSUPPORTED);
	}
	if (old.ip.from != ip->to || !client_of(ip->to, &outer.to))
		return drop(UNKNOWN);
	new.ip.from.half[0] = outer.to.half[0];
	new.ip.from.half[1] = outer.to.half[1];
	embed(o, old.ip.to, &new.ip.to);
	payload = old.payload;
	__u8 next = old.ip.protocol;
	switch (next) {
	case ICMP:
		next = ICMPV6;
		if (old.payload & htonl(0xf7000000)) // neither 8 nor 0
			return drop(UNSUPPORTED);
		payload = (old.payload & htonl(0x00ffffff)) | (old.payload & htonl(8u << 24) ? htonl(128u << 24) : htonl(129u << 24));
	case TCP:
	case UDP:
		break;
	default:
		return drop(UNSUPPORTED);
	}
	sum = ntohs(old.ip.length);
	if (sum < sizeof(struct ipv4))
		return drop(UNSUPPORTED);
	header6(&new.ip, old.ip.tos, sum - sizeof(struct ipv4), next, old.ip.ttl);

	*(slot *)&new.payload = payload; // and nothing behind it
	embed(o, ip->from, &outer.from);
	icmp_header(&new.icmp, type, code, 0, value);
	sum = csum_diff(&old, sizeof(old), &new, ERROR6, 0);
	length += ERROR6 - sizeof(old);
	icmp_header(&new.icmp, type, code, fold(pseudo_sum(&outer, length, ICMPV6, sum)), value);
	header6(&outer, ip->tos, length, ICMPV6, ip->ttl);
	if (change_proto(skb, htons(ETH_P_IPV6), 0) ||
	    adjust_room(skb, ERROR6 - sizeof(old), BPF_ADJ_ROOM_NET, 0) ||
	    store(skb, L3, &outer, sizeof(outer), BPF_F_RECOMPUTE_CSUM) ||
	    store(skb, L3 + sizeof(outer), &new, ERROR6, BPF_F_RECOMPUTE_CSUM))
		return drop(UNSUPPORTED);
	change_type(skb, 0 /* for this host */);
	return TC_ACT_OK;
}

SEC("program/6") int to6(struct __sk_buff *skb)
{
	const struct options *o = settings();
	struct fragment frag __attribute__((aligned(8))) = {};
	struct ipv4 old __attribute__((aligned(8)));
	struct ipv6 new;
	struct icmp icmp = {};
	__u32 length, l4 = L3 + sizeof(new), check = 0;
	__sum16 udp = 0;
	__u8 next;
	__u16 offset;
	__s64 diff;

	// Packets with options have the time they need to be dropped: nobody else sends any.
	if (!o || skb->protocol != htons(ETH_P_IP) || load(skb, L3, &old, sizeof(old)) || old.version_ihl != 0x45)
		return drop(UNSUPPORTED);
	length = ntohs(old.length);
	if (length < sizeof(old) || L3 + length > skb->len)
		return drop(UNSUPPORTED);
	length -= sizeof(old);
	offset = ntohl(old.id_frag) & (MF | OFFSET);
	switch (next = old.protocol) {
	case TCP:
		check = offsetof(struct { __u8 before[16]; __sum16 check; }, check);
		break;
	case UDP:
		check = offsetof(struct { __u8 before[6]; __sum16 check; }, check);
		if (!(offset & OFFSET) && load(skb, L3 + sizeof(old) + check, &udp, sizeof(udp)))
			return drop(UNSUPPORTED);
		break;
	case ICMP:
		if (offset || load(skb, L3 + sizeof(old), &icmp, sizeof(icmp)))
			return drop(UNSUPPORTED);
		if (icmp.type != 8 && icmp.type != 0)
			return error_to6(skb, o, &old, length);
		next = ICMPV6;
		check = offsetof(struct icmp, check);
		break;
	default:
		return drop(UNSUPPORTED);
	}
	if (!client_of(old.to, &new.to))
		return drop(UNKNOWN);
	embed(o, old.from, &new.from);

	__u16 computed = 0;
	if (old.protocol == UDP && !(offset & OFFSET) && !udp) {
		// Without all of it, there is nothing to compute it from.
		if (offset || udp_sum(skb, &new, length, &udp))
			return drop(UNSUPPORTED);
		computed = 1;
	}
	if (next == ICMPV6)
		diff = pseudo_sum(&new, length, ICMPV6, 0);
	else
		diff = csum_diff(&old.from, 2 * sizeof(old.from), &new.from, 2 * sizeof(new.from), 0);
	if (offset) {
		*(slot *)&frag = pair(htonl((__u32)next << 24 | (offset & OFFSET) << 3 | (offset & MF ? 1 : 0)), htonl(ntohl(old.id_frag) >> 16));
		header6(&new, old.tos, length + sizeof(frag), FRAGMENT, old.ttl);
		l4 += sizeof(frag);
	} else {
		header6(&new, old.tos, length, next, old.ttl);
	}
	if (change_proto(skb, htons(ETH_P_IPV6), 0) || store(skb, L3, &new, sizeof(new), BPF_F_RECOMPUTE_CSUM))
		return drop(UNSUPPORTED);
	if (offset && (adjust_room(skb, sizeof(frag), BPF_ADJ_ROOM_NET, 0) ||
		       store(skb, L3 + sizeof(new), &frag, sizeof(frag), BPF_F_RECOMPUTE_CSUM)))
		return drop(UNSUPPORTED);
	if (next == ICMPV6) {
		__be16 before = *(__be16 *)&icmp, after = icmp.type == 8 ? htons(128 << 8) : htons(129 << 8);

		after |= before & htons(0xff);
		if (l4_csum_replace(skb, l4 + check, before, after, 2) || store(skb, l4, &after, sizeof(after), 0))
			return drop(UNSUPPORTED);
	}
	if (computed) {
		if (store(skb, l4 + check, &udp, sizeof(udp), BPF_F_RECOMPUTE_CSUM))
			return drop(UNSUPPORTED);
	} else if (!(offset & OFFSET) &&
		   l4_csum_replace(skb, l4 + check, 0, diff, BPF_F_PSEUDO_HDR | (next == UDP ? BPF_F_MARK_MANGLED_0 : 0))) {
		return drop(UNSUPPORTED);
	}
	change_type(skb, 0 /* for this host */);
	return TC_ACT_OK;
}

SEC("license") char gpl[] = "GPL";
