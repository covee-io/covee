package main

import (
	"encoding/binary"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"tailscale.com/net/tsaddr"
)

// A tunnel that carries several networks changes addresses in raw IP packets
// (tunnel.go says when and why). This file holds the editing: addresses and
// their checksums, the packet an ICMP error quotes, the names and addresses
// in the name service's DNS messages, and the stand-in addresses of a
// network whose own addresses another network also uses.

var (
	nameService4 = netip.AddrFrom4(nameServiceV4)
	nameService6 = netip.AddrFrom16(nameServiceV6)
)

// isNameService reports whether a is the name service every network has at
// the same address (100.100.100.100, fd7a:115c:a1e0::53).
func isNameService(a netip.Addr) bool { return a == nameService4 || a == nameService6 }

// inNetworkRange reports whether a is an address a network gives a device.
func inNetworkRange(a netip.Addr) bool {
	if isNameService(a) {
		return false
	}
	return tsaddr.CGNATRange().Contains(a) || tsaddr.TailscaleULARange().Contains(a)
}

// packetAddrs returns the source and destination of a valid IP packet.
func packetAddrs(p []byte) (src, dst netip.Addr) {
	if p[0]>>4 == 4 {
		return netip.AddrFrom4([4]byte(p[12:16])), netip.AddrFrom4([4]byte(p[16:20]))
	}
	return netip.AddrFrom16([16]byte(p[8:24])), netip.AddrFrom16([16]byte(p[24:40]))
}

// transport finds where a valid packet's transport header starts. It reports
// false for the later fragments of a packet, which carry none.
func transport(p []byte) (proto byte, off int, ok bool) {
	if p[0]>>4 == 4 {
		if binary.BigEndian.Uint16(p[6:8])&0x1fff != 0 {
			return 0, 0, false
		}
		return p[9], int(p[0]&15) * 4, true
	}
	proto, off = p[6], 40
	for range 8 {
		switch proto {
		case 0, 43, 60: // hop-by-hop options, routing, destination options
			if len(p) < off+8 {
				return 0, 0, false
			}
			proto, off = p[off], off+(int(p[off+1])+1)*8
		case 44: // fragment
			if len(p) < off+8 || binary.BigEndian.Uint16(p[off+2:off+4])>>3 != 0 {
				return 0, 0, false
			}
			proto, off = p[off], off+8
		default:
			return proto, off, off <= len(p)
		}
	}
	return 0, 0, false
}

// adjust updates a checksum for bytes it covers that changed from old to new
// (RFC 1624). odd says the bytes start in the second half of a 16-bit word.
func adjust(sum, old, new []byte, odd bool) {
	c := uint32(^binary.BigEndian.Uint16(sum))
	add := func(b []byte, complement bool) {
		word := func(hi, lo byte) {
			w := uint16(hi)<<8 | uint16(lo)
			if complement {
				w = ^w
			}
			c += uint32(w)
		}
		if odd && len(b) > 0 {
			word(0, b[0])
			b = b[1:]
		}
		for ; len(b) >= 2; b = b[2:] {
			word(b[0], b[1])
		}
		if len(b) == 1 {
			word(b[0], 0)
		}
	}
	add(old, true)
	add(new, false)
	for c>>16 != 0 {
		c = c&0xffff + c>>16
	}
	binary.BigEndian.PutUint16(sum, ^uint16(c))
}

// addressField is where a packet keeps its source or destination.
func addressField(p []byte, source bool) []byte {
	switch {
	case p[0]>>4 == 4 && source:
		return p[12:16]
	case p[0]>>4 == 4:
		return p[16:20]
	case source:
		return p[8:24]
	}
	return p[24:40]
}

// transportChecksum returns the checksum of a packet's TCP, UDP or ICMPv6
// header, the ones that also cover the packet's addresses. udp reports a UDP
// checksum, which has its own rules for zero.
func transportChecksum(p []byte) (sum []byte, udp bool) {
	proto, off, ok := transport(p)
	if !ok {
		return nil, false
	}
	switch {
	case proto == 6 && len(p) >= off+18:
		return p[off+16 : off+18], false
	case proto == 17 && len(p) >= off+8:
		return p[off+6 : off+8], true
	case proto == 58 && p[0]>>4 == 6 && len(p) >= off+4:
		return p[off+2 : off+4], false
	}
	return nil, false
}

// adjustTransport updates the transport checksum for covered bytes that
// changed. An IPv4 UDP packet sent without a checksum (zero) stays without.
func adjustTransport(p []byte, old, new []byte, odd bool) {
	sum, udp := transportChecksum(p)
	if sum == nil || (udp && p[0]>>4 == 4 && sum[0] == 0 && sum[1] == 0) {
		return
	}
	adjust(sum, old, new, odd)
	if udp && sum[0] == 0 && sum[1] == 0 {
		sum[0], sum[1] = 0xff, 0xff
	}
}

// setAddress replaces a valid packet's source or destination with an address
// of the same family, keeping its checksums right.
func setAddress(p []byte, source bool, to netip.Addr) {
	field, with := addressField(p, source), to.AsSlice()
	if len(field) != len(with) {
		return
	}
	var old [16]byte
	n := copy(old[:], field)
	copy(field, with)
	if p[0]>>4 == 4 {
		adjust(p[10:12], old[:n], with, false)
	}
	adjustTransport(p, old[:n], with, false)
}

// quoted returns the packet an ICMP error carries back to its sender, and
// the error's own checksum when that covers the quoted addresses (ICMPv6).
func quoted(p []byte) (inner, sum []byte) {
	proto, off, ok := transport(p)
	if !ok || len(p) < off+8 {
		return nil, nil
	}
	switch {
	case p[0]>>4 == 4 && proto == 1:
		// Destination unreachable, source quench, redirect, time exceeded,
		// parameter problem.
		if t := p[off]; t != 3 && t != 4 && t != 5 && t != 11 && t != 12 {
			return nil, nil
		}
		inner = p[off+8:]
		if len(inner) < 20 || inner[0]>>4 != 4 || len(inner) < int(inner[0]&15)*4 || inner[0]&15 < 5 {
			return nil, nil
		}
		return inner, nil
	case p[0]>>4 == 6 && proto == 58:
		// Destination unreachable, packet too big, time exceeded, parameter problem.
		if t := p[off]; t < 1 || t > 4 {
			return nil, nil
		}
		inner = p[off+8:]
		if len(inner) < 40 || inner[0]>>4 != 6 {
			return nil, nil
		}
		return inner, p[off+2 : off+4]
	}
	return nil, nil
}

// setQuoted replaces an address in the packet an ICMP error quotes. The
// quoted IPv4 header's own checksum takes the change, which leaves the ICMP
// checksum as it was; ICMPv6 covers the quoted addresses directly.
func setQuoted(inner, sum []byte, source bool, to netip.Addr) {
	field, with := addressField(inner, source), to.AsSlice()
	if len(field) != len(with) {
		return
	}
	var old [16]byte
	n := copy(old[:], field)
	copy(field, with)
	if inner[0]>>4 == 4 {
		adjust(inner[10:12], old[:n], with, false)
	} else {
		adjust(sum, old[:n], with, false)
	}
}

// dnsMessage returns the DNS message of a UDP packet to (query) or from the
// name service's port 53.
func dnsMessage(p []byte, query bool) []byte {
	proto, off, ok := transport(p)
	if !ok || proto != 17 || len(p) < off+8+12 {
		return nil
	}
	port := p[off : off+2]
	if query {
		port = p[off+2 : off+4]
	}
	if binary.BigEndian.Uint16(port) != 53 {
		return nil
	}
	return p[off+8:]
}

// skipName returns where the DNS name at off ends.
func skipName(msg []byte, off int) (int, bool) {
	for off < len(msg) {
		l := int(msg[off])
		switch {
		case l == 0:
			return off + 1, true
		case l&0xc0 == 0xc0:
			return off + 2, off+2 <= len(msg)
		case l&0xc0 != 0:
			return 0, false
		}
		off += 1 + l
	}
	return 0, false
}

// queriedName returns the name a DNS query to the name service asks for, in
// lowercase and without its final dot.
func queriedName(p []byte) (string, bool) {
	msg := dnsMessage(p, true)
	if msg == nil || msg[2]&0x80 != 0 || binary.BigEndian.Uint16(msg[4:6]) == 0 {
		return "", false
	}
	var name []byte
	for off := 12; off < len(msg); {
		l := int(msg[off])
		if l == 0 {
			return strings.ToLower(string(name)), true
		}
		if l&0xc0 != 0 || off+1+l > len(msg) || len(name)+l > 253 {
			return "", false
		}
		if len(name) > 0 {
			name = append(name, '.')
		}
		name = append(name, msg[off+1:off+1+l]...)
		off += 1 + l
	}
	return "", false
}

// answeredAddresses calls each for the IPv4 and IPv6 addresses the records
// of a DNS answer from the name service carry, with where each sits in msg.
func answeredAddresses(msg []byte, each func(address []byte, off int)) {
	if len(msg) < 12 || msg[2]&0x80 == 0 {
		return
	}
	off, ok := 12, true
	for range binary.BigEndian.Uint16(msg[4:6]) {
		if off, ok = skipName(msg, off); !ok || off+4 > len(msg) {
			return
		}
		off += 4
	}
	records := int(binary.BigEndian.Uint16(msg[6:8])) + int(binary.BigEndian.Uint16(msg[8:10])) + int(binary.BigEndian.Uint16(msg[10:12]))
	for range records {
		if off, ok = skipName(msg, off); !ok || off+10 > len(msg) {
			return
		}
		kind, class := binary.BigEndian.Uint16(msg[off:]), binary.BigEndian.Uint16(msg[off+2:])
		length := int(binary.BigEndian.Uint16(msg[off+8:]))
		off += 10
		if off+length > len(msg) {
			return
		}
		if class == 1 && ((kind == 1 && length == 4) || (kind == 28 && length == 16)) {
			each(msg[off:off+length], off)
		}
		off += length
	}
}

// reverseAddress returns the address a reverse lookup name stands for, such
// as 7.0.64.100.in-addr.arpa for 100.64.0.7.
func reverseAddress(name string) (netip.Addr, bool) {
	if labels, ok := strings.CutSuffix(name, ".in-addr.arpa"); ok {
		parts := strings.Split(labels, ".")
		if len(parts) != 4 {
			return netip.Addr{}, false
		}
		var a [4]byte
		for i, part := range parts {
			n, err := strconv.ParseUint(part, 10, 8)
			if err != nil {
				return netip.Addr{}, false
			}
			a[3-i] = byte(n)
		}
		return netip.AddrFrom4(a), true
	}
	if labels, ok := strings.CutSuffix(name, ".ip6.arpa"); ok {
		parts := strings.Split(labels, ".")
		if len(parts) != 32 {
			return netip.Addr{}, false
		}
		var a [16]byte
		for i, part := range parts {
			n, err := strconv.ParseUint(part, 16, 4)
			if err != nil || len(part) != 1 {
				return netip.Addr{}, false
			}
			at := 31 - i
			a[at/2] |= byte(n) << (4 * (1 - at%2))
		}
		return netip.AddrFrom16(a), true
	}
	return netip.Addr{}, false
}

// The stand-in addresses of this device. Two networks can give different
// devices the same address: every network set up before Covee gave each its
// own range hands out 100.64.0.1, 100.64.0.2 and so on. When a network's
// addresses are already taken by one connected before it, its devices get
// stand-ins here: 100.(112+block).x.y for IPv4, keeping the last two numbers
// when they are free, and the same address under fd7a:115c:a1e<block>::/48
// for IPv6. They exist on this device only; the network's name service
// answers with them, and the device list shows them.
const (
	standInBlocks = 15 // blocks 1 to 15
	standInFirst  = 112
)

type aliases struct {
	block byte
	mu    sync.Mutex
	// used maps the network's own addresses to their stand-ins. A device
	// keeps its stand-in for as long as the network stays connected, so that
	// what already talks to it goes on working when the other network leaves.
	used map[netip.Addr]netip.Addr
	// real maps IPv4 stand-ins back; an IPv6 stand-in names its own address.
	real map[netip.Addr]netip.Addr
}

func newAliases(block byte) *aliases {
	return &aliases{block: block, used: map[netip.Addr]netip.Addr{}, real: map[netip.Addr]netip.Addr{}}
}

// routes are what the system sends into the tunnel for this network's
// stand-ins.
func (a *aliases) routes() (v4, v6 netip.Prefix) {
	six := tsaddr.TailscaleULARange().Addr().As16()
	six[5] |= a.block
	return netip.PrefixFrom(netip.AddrFrom4([4]byte{100, standInFirst + a.block, 0, 0}), 16), netip.PrefixFrom(netip.AddrFrom16(six), 48)
}

// inUse reports whether any device of the network has a stand-in.
func (a *aliases) inUse() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.used) > 0
}

// current returns the stand-in in use for one of the network's own addresses.
func (a *aliases) current(own netip.Addr) (netip.Addr, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	standIn, ok := a.used[own]
	return standIn, ok
}

// use gives one of the network's own addresses a stand-in, the same one
// every time. first reports the network's first stand-in, which needs its
// routes; ok is false when the block has no address left.
func (a *aliases) use(own netip.Addr) (standIn netip.Addr, first, ok bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if standIn, ok := a.used[own]; ok {
		return standIn, false, true
	}
	if own.Is6() {
		six := own.As16()
		six[5] |= a.block
		standIn = netip.AddrFrom16(six)
	} else {
		four := own.As4()
		want := [4]byte{100, standInFirst + a.block, four[2], four[3]}
		for tries := 0; ; tries++ {
			if tries == 1<<16 {
				return netip.Addr{}, false, false
			}
			// x.y.0.0 and x.y.255.255 stay free: some systems treat them as
			// the range's network and broadcast addresses.
			edge := (want[2] == 0 && want[3] == 0) || (want[2] == 255 && want[3] == 255)
			if _, taken := a.real[netip.AddrFrom4(want)]; !taken && !edge {
				break
			}
			if want[3]++; want[3] == 0 {
				want[2]++
			}
		}
		standIn = netip.AddrFrom4(want)
		a.real[standIn] = own
	}
	a.used[own] = standIn
	return standIn, len(a.used) == 1, true
}

// ownAddress returns the network's own address behind a stand-in.
func (a *aliases) ownAddress(standIn netip.Addr) (netip.Addr, bool) {
	if standIn.Is6() {
		six := standIn.As16()
		six[5] &^= 0x0f
		return netip.AddrFrom16(six), true
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	own, ok := a.real[standIn]
	return own, ok
}

// standInBlock returns the block a stand-in address belongs to.
func standInBlock(a netip.Addr) (byte, bool) {
	if a.Is4() {
		four := a.As4()
		block := four[1] - standInFirst
		return block, four[0] == 100 && four[1] > standInFirst && block <= standInBlocks
	}
	six, ula := a.As16(), tsaddr.TailscaleULARange().Addr().As16()
	block := six[5] & 0x0f
	six[5] &^= 0x0f
	return block, block != 0 && [6]byte(six[:6]) == [6]byte(ula[:6])
}
