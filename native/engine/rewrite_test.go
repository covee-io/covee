package main

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// The packets here are built and checked with their own checksum code, not
// the code under test.

func onesSum(parts ...[]byte) uint16 {
	var sum uint32
	for _, b := range parts {
		for ; len(b) >= 2; b = b[2:] {
			sum += uint32(binary.BigEndian.Uint16(b))
		}
		if len(b) == 1 {
			sum += uint32(b[0]) << 8
		}
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return uint16(sum)
}

func pseudoHeader(src, dst netip.Addr, proto byte, length int) []byte {
	out := append(src.AsSlice(), dst.AsSlice()...)
	if src.Is4() {
		return append(out, 0, proto, byte(length>>8), byte(length))
	}
	return append(out, 0, 0, byte(length>>8), byte(length), 0, 0, 0, proto)
}

// ipPacket wraps a transport segment whose checksum field, at sumAt, is
// zero, and fills that checksum in unless noSum.
func ipPacket(src, dst netip.Addr, proto byte, segment []byte, sumAt int, noSum bool) []byte {
	segment = append([]byte(nil), segment...)
	if !noSum {
		pseudo := proto != 1 // ICMP for IPv4 covers the message alone
		var parts [][]byte
		if pseudo {
			parts = append(parts, pseudoHeader(src, dst, proto, len(segment)))
		}
		sum := ^onesSum(append(parts, segment)...)
		if proto == 17 && sum == 0 {
			sum = 0xffff // a UDP checksum of zero means none
		}
		binary.BigEndian.PutUint16(segment[sumAt:], sum)
	}
	if src.Is4() {
		header := make([]byte, 20)
		header[0], header[8], header[9] = 0x45, 64, proto
		binary.BigEndian.PutUint16(header[2:], uint16(20+len(segment)))
		copy(header[12:], src.AsSlice())
		copy(header[16:], dst.AsSlice())
		binary.BigEndian.PutUint16(header[10:], ^onesSum(header))
		return append(header, segment...)
	}
	header := make([]byte, 40)
	header[0], header[6], header[7] = 0x60, proto, 64
	binary.BigEndian.PutUint16(header[4:], uint16(len(segment)))
	copy(header[8:], src.AsSlice())
	copy(header[24:], dst.AsSlice())
	return append(header, segment...)
}

func udpPacket(src, dst netip.Addr, from, to uint16, payload []byte, noSum bool) []byte {
	segment := make([]byte, 8, 8+len(payload))
	binary.BigEndian.PutUint16(segment[0:], from)
	binary.BigEndian.PutUint16(segment[2:], to)
	binary.BigEndian.PutUint16(segment[4:], uint16(8+len(payload)))
	return ipPacket(src, dst, 17, append(segment, payload...), 6, noSum)
}

func tcpPacket(src, dst netip.Addr, payload []byte) []byte {
	segment := make([]byte, 20, 20+len(payload))
	binary.BigEndian.PutUint16(segment[0:], 50000)
	binary.BigEndian.PutUint16(segment[2:], 22)
	segment[12] = 5 << 4
	return ipPacket(src, dst, 6, append(segment, payload...), 16, false)
}

// icmpError is a "destination unreachable" from src to dst about quote.
func icmpError(src, dst netip.Addr, quote []byte) []byte {
	if src.Is4() {
		return ipPacket(src, dst, 1, append([]byte{3, 3, 0, 0, 0, 0, 0, 0}, quote...), 2, false)
	}
	return ipPacket(src, dst, 58, append([]byte{1, 4, 0, 0, 0, 0, 0, 0}, quote...), 2, false)
}

// checkPacket fails unless p goes from src to dst with every checksum right.
func checkPacket(t *testing.T, what string, p []byte, src, dst netip.Addr) {
	t.Helper()
	if !validIPPacket(p) {
		t.Fatalf("%s: not a valid IP packet", what)
	}
	gotSrc, gotDst := packetAddrs(p)
	if gotSrc != src || gotDst != dst {
		t.Fatalf("%s: goes %s -> %s, want %s -> %s", what, gotSrc, gotDst, src, dst)
	}
	header := 40
	if src.Is4() {
		header = 20
		if onesSum(p[:20]) != 0xffff {
			t.Fatalf("%s: wrong IPv4 header checksum", what)
		}
	}
	proto, segment := p[6], p[header:]
	if src.Is4() {
		proto = p[9]
	}
	switch {
	case proto == 1:
		if onesSum(segment) != 0xffff {
			t.Fatalf("%s: wrong ICMP checksum", what)
		}
	case proto == 17 && src.Is4() && segment[6] == 0 && segment[7] == 0:
		// Sent without a checksum.
	default:
		if onesSum(pseudoHeader(src, dst, proto, len(segment)), segment) != 0xffff {
			t.Fatalf("%s: wrong transport checksum (protocol %d)", what, proto)
		}
	}
}

var (
	deviceA  = netip.MustParseAddr("100.64.0.2")
	deviceB  = netip.MustParseAddr("100.71.16.9")
	peerReal = netip.MustParseAddr("100.64.0.1")
	peerSeen = netip.MustParseAddr("100.114.0.1")
	device6A = netip.MustParseAddr("fd7a:115c:a1e0::2")
	device6B = netip.MustParseAddr("fd7a:115c:a1e0:77::9")
	peer6    = netip.MustParseAddr("fd7a:115c:a1e0::1")
	peer6As  = netip.MustParseAddr("fd7a:115c:a1e2::1")
)

func TestChangingAnAddressKeepsEveryChecksumRight(t *testing.T) {
	odd, even := []byte("an odd payload!"), []byte("an even payload!")
	for _, c := range []struct {
		what   string
		packet []byte
		v6     bool
	}{
		{"IPv4 UDP", udpPacket(deviceA, peerSeen, 40000, 4000, even, false), false},
		{"IPv4 UDP, odd length", udpPacket(deviceA, peerSeen, 40001, 4001, odd, false), false},
		{"IPv4 UDP without a checksum", udpPacket(deviceA, peerSeen, 40002, 4002, odd, true), false},
		{"IPv4 TCP", tcpPacket(deviceA, peerSeen, odd), false},
		{"IPv4 ICMP error", icmpError(deviceA, peerSeen, udpPacket(peerSeen, deviceA, 1, 2, even, false)[:28]), false},
		{"IPv6 UDP", udpPacket(device6A, peer6As, 40003, 4003, odd, false), true},
		{"IPv6 ICMP error", icmpError(device6A, peer6As, udpPacket(peer6As, device6A, 1, 2, odd, false)), true},
	} {
		from, to, newFrom, newTo := deviceA, peerSeen, deviceB, peerReal
		if c.v6 {
			from, to, newFrom, newTo = device6A, peer6As, device6B, peer6
		}
		checkPacket(t, c.what+" as built", c.packet, from, to)
		setAddress(c.packet, true, newFrom)
		checkPacket(t, c.what+" with a new source", c.packet, newFrom, to)
		setAddress(c.packet, false, newTo)
		checkPacket(t, c.what+" with a new destination", c.packet, newFrom, newTo)
	}
	// A checksum that comes out as zero is sent as all ones: zero means none.
	for port := uint16(1); port != 0; port++ {
		p := udpPacket(deviceA, peerSeen, port, 53, nil, false)
		setAddress(p, false, peerReal)
		if sum := binary.BigEndian.Uint16(p[26:]); sum == 0 {
			t.Fatalf("source port %d: the changed packet claims to have no checksum", port)
		}
		if port%251 == 0 {
			checkPacket(t, "UDP with any checksum", p, deviceA, peerReal)
		}
	}
	// A packet of the other family is left alone.
	p := udpPacket(deviceA, peerSeen, 1, 2, even, false)
	setAddress(p, true, device6A)
	checkPacket(t, "IPv4 packet given an IPv6 address", p, deviceA, peerSeen)
}

func TestThePacketAnErrorQuotesIsChangedToo(t *testing.T) {
	// The system refuses a packet the peer sent: it quotes peerSeen -> deviceA.
	quote := udpPacket(peerSeen, deviceA, 4000, 40000, []byte("payload."), false)
	p := icmpError(deviceA, peerSeen, quote)
	inner, sum := quoted(p)
	if inner == nil || sum != nil {
		t.Fatal("no quoted packet found in an IPv4 error")
	}
	setQuoted(inner, sum, true, peerReal)
	setQuoted(inner, sum, false, deviceB)
	checkPacket(t, "IPv4 error", p, deviceA, peerSeen)
	if from, to := packetAddrs(inner); from != peerReal || to != deviceB || onesSum(inner[:20]) != 0xffff {
		t.Fatalf("quoted IPv4 packet goes %s -> %s, header sum %#x", from, to, onesSum(inner[:20]))
	}

	quote = udpPacket(peer6As, device6A, 4000, 40000, []byte("payload"), false)
	p = icmpError(device6A, peer6As, quote)
	inner, sum = quoted(p)
	if inner == nil || sum == nil {
		t.Fatal("no quoted packet found in an IPv6 error")
	}
	setQuoted(inner, sum, true, peer6)
	setQuoted(inner, sum, false, device6B)
	checkPacket(t, "IPv6 error", p, device6A, peer6As)
	if from, to := packetAddrs(inner); from != peer6 || to != device6B {
		t.Fatalf("quoted IPv6 packet goes %s -> %s", from, to)
	}

	// Echo requests and replies quote nothing.
	echo := ipPacket(deviceA, peerSeen, 1, []byte{8, 0, 0, 0, 0, 1, 0, 1, 'p', 'i', 'n', 'g'}, 2, false)
	if inner, _ := quoted(echo); inner != nil {
		t.Fatal("an echo request was read as an error")
	}
	if inner, _ := quoted(udpPacket(deviceA, peerSeen, 1, 2, quote, false)); inner != nil {
		t.Fatal("a UDP packet was read as an error")
	}
	// Later fragments carry no transport header.
	fragment := udpPacket(deviceA, peerSeen, 1, 2, []byte("fragment"), false)
	binary.BigEndian.PutUint16(fragment[6:], 185)
	binary.BigEndian.PutUint16(fragment[10:], 0)
	binary.BigEndian.PutUint16(fragment[10:], ^onesSum(fragment[:20]))
	before := append([]byte(nil), fragment[20:]...)
	setAddress(fragment, false, peerReal)
	if string(fragment[20:]) != string(before) || onesSum(fragment[:20]) != 0xffff {
		t.Fatal("a later fragment's payload was changed, or its header checksum is wrong")
	}
}

func TestStandInAddresses(t *testing.T) {
	a := newAliases(2)
	v4, v6 := a.routes()
	if v4.String() != "100.114.0.0/16" || v6.String() != "fd7a:115c:a1e2::/48" {
		t.Fatalf("routes %s, %s", v4, v6)
	}
	if a.inUse() {
		t.Fatal("stand-ins in use before any was given")
	}
	got, first, ok := a.use(peerReal)
	if got != peerSeen || !first || !ok {
		t.Fatalf("first stand-in %s (first %v, ok %v)", got, first, ok)
	}
	if again, first, _ := a.use(peerReal); again != got || first {
		t.Fatalf("the same device got %s the second time (first %v)", again, first)
	}
	// Another device whose address ends the same gets the next free one.
	other, _, _ := a.use(netip.MustParseAddr("100.80.0.1"))
	if other.String() != "100.114.0.2" {
		t.Fatalf("second device ending .0.1 got %s", other)
	}
	// The range's first and last addresses are never given.
	if edge, _, _ := a.use(netip.MustParseAddr("100.70.255.255")); edge.String() != "100.114.0.3" {
		t.Fatalf("a device ending .255.255 got %s", edge)
	}
	six, _, _ := a.use(peer6)
	if six != peer6As {
		t.Fatalf("IPv6 stand-in %s", six)
	}
	for standIn, own := range map[netip.Addr]netip.Addr{peerSeen: peerReal, other: netip.MustParseAddr("100.80.0.1"), peer6As: peer6} {
		if back, ok := a.ownAddress(standIn); !ok || back != own {
			t.Fatalf("%s stands for %s (%v), want %s", standIn, back, ok, own)
		}
		if seen, ok := a.current(own); !ok || seen != standIn {
			t.Fatalf("%s is shown as %s (%v), want %s", own, seen, ok, standIn)
		}
		if block, ok := standInBlock(standIn); !ok || block != 2 {
			t.Fatalf("%s is in block %d (%v)", standIn, block, ok)
		}
	}
	if _, ok := a.ownAddress(netip.MustParseAddr("100.114.9.9")); ok {
		t.Fatal("an address nobody was given stands for something")
	}
	for _, plain := range []string{"100.64.0.1", "100.112.0.1", "100.100.100.100", "10.0.0.1", "fd7a:115c:a1e0::1", "fd7a:115c:a1f0::1", "2001:db8::1"} {
		if block, ok := standInBlock(netip.MustParseAddr(plain)); ok {
			t.Fatalf("%s was read as a stand-in of block %d", plain, block)
		}
	}
	for _, c := range []struct {
		address string
		in      bool
	}{{"100.64.0.1", true}, {"100.127.255.254", true}, {"100.100.100.100", false}, {"100.128.0.1", false}, {"192.0.2.1", false},
		{"fd7a:115c:a1e0::1", true}, {"fd7a:115c:a1e0::53", false}, {"fd7a:115c:a1e1::1", false}} {
		if got := inNetworkRange(netip.MustParseAddr(c.address)); got != c.in {
			t.Fatalf("inNetworkRange(%s) = %v", c.address, got)
		}
	}
}

// dnsQuery is a lookup from src, port to the name service; the message ID
// is the port.
func dnsQuery(t *testing.T, src netip.Addr, port uint16, name string, kind dnsmessage.Type) []byte {
	t.Helper()
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: port, RecursionDesired: true}, Questions: []dnsmessage.Question{{
		Name: dnsmessage.MustNewName(name), Type: kind, Class: dnsmessage.ClassINET}}}
	wire, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	service := nameService4
	if src.Is6() {
		service = nameService6
	}
	return udpPacket(src, service, port, 53, wire, false)
}

func TestNamesAndAddressesInLookups(t *testing.T) {
	for name, want := range map[string]string{"Mac-Mini.Two.Test.": "mac-mini.two.test", "1.0.64.100.in-addr.arpa.": "1.0.64.100.in-addr.arpa"} {
		if got, ok := queriedName(dnsQuery(t, deviceA, 53000, name, dnsmessage.TypeA)); !ok || got != want {
			t.Fatalf("queriedName(%s) = %q, %v", name, got, ok)
		}
	}
	if got, ok := queriedName(dnsQuery(t, device6A, 53000, "mac.two.test.", dnsmessage.TypeAAAA)); !ok || got != "mac.two.test" {
		t.Fatalf("queriedName over IPv6 = %q, %v", got, ok)
	}
	if _, ok := queriedName(tcpPacket(deviceA, nameService4, []byte("not a lookup"))); ok {
		t.Fatal("a TCP packet was read as a lookup")
	}
	if _, ok := queriedName(udpPacket(deviceA, nameService4, 53000, 80, make([]byte, 20), false)); ok {
		t.Fatal("a packet to another port was read as a lookup")
	}
	for name, want := range map[string]string{
		"7.0.64.100.in-addr.arpa": "100.64.0.7",
		"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa": "fd7a:115c:a1e0::1",
	} {
		if got, ok := reverseAddress(name); !ok || got.String() != want {
			t.Fatalf("reverseAddress(%s) = %s, %v", name, got, ok)
		}
	}
	for _, name := range []string{"mac.two.test", "0.64.100.in-addr.arpa", "256.0.64.100.in-addr.arpa", "x.0.0.0.ip6.arpa"} {
		if got, ok := reverseAddress(name); ok {
			t.Fatalf("reverseAddress(%s) = %s", name, got)
		}
	}

	// An answer with a compressed name, an alias and both kinds of address.
	name := dnsmessage.MustNewName("mac.two.test.")
	reply := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 0x1234, Response: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Answers: []dnsmessage.Resource{
			{Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET}, Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("m.two.test.")}},
			{Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: peerReal.As4()}},
			{Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AAAAResource{AAAA: peer6.As16()}},
		},
	}
	wire, err := reply.Pack() // Pack compresses names
	if err != nil {
		t.Fatal(err)
	}
	p := udpPacket(nameService4, deviceB, 53, 53000, wire, false)
	var found []string
	answeredAddresses(dnsMessage(p, false), func(address []byte, _ int) {
		a, _ := netip.AddrFromSlice(address)
		found = append(found, a.String())
	})
	if len(found) != 2 || found[0] != peerReal.String() || found[1] != peer6.String() {
		t.Fatalf("addresses found in the answer: %v", found)
	}
	// A question is not an answer, and a cut-off answer is read as far as it goes.
	answeredAddresses(dnsMessage(dnsQuery(t, deviceA, 53000, "mac.two.test.", dnsmessage.TypeA), true), func([]byte, int) {
		t.Fatal("an address was found in a question")
	})
	for cut := 12; cut < len(wire); cut++ {
		answeredAddresses(wire[:cut], func([]byte, int) {})
	}
}
