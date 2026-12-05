package main

import (
	"bytes"
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// twoLanes is the packet path of a device on two networks, without their
// engines: in the first it is deviceA, in the second deviceB, and the
// second's device peerReal is already reached under the stand-in peerSeen.
// Neither has a route to anything until a test gives it some (routesTo);
// tunnel_test.go has the engines' own routes.
func twoLanes(t testing.TB) (*view, *lane, *lane) {
	t.Helper()
	tun := &tunnel{kick: make(chan struct{}, 1)}
	one := &lane{e: &engine{}, alias: newAliases(1), own: [2]netip.Addr{deviceA, device6A}, routes: routesTo(), domains: []string{"one.test", "64.100.in-addr.arpa"}}
	two := &lane{e: &engine{}, alias: newAliases(2), own: [2]netip.Addr{deviceB, device6B}, routes: routesTo(), domains: []string{"two.test", "corp.two.test", "64.100.in-addr.arpa"}}
	if got, _, _ := two.alias.use(peerReal); got != peerSeen {
		t.Fatalf("stand-in %s", got)
	}
	if got, _, _ := two.alias.use(peer6); got != peer6As {
		t.Fatalf("stand-in %s", got)
	}
	v := &view{t: tun, lanes: []*lane{one, two}, local: [2]netip.Addr{deviceA, device6A}}
	v.byBlock[1], v.byBlock[2] = one, two
	return v, one, two
}

// routesTo is a network's routes: how exact its route to an address is.
func routesTo(prefixes ...string) func(netip.Addr) (int, bool) {
	return func(a netip.Addr) (bits int, ok bool) {
		for _, text := range prefixes {
			if p := netip.MustParsePrefix(text); p.Contains(a) && (!ok || p.Bits() > bits) {
				bits, ok = p.Bits(), true
			}
		}
		return bits, ok
	}
}

func TestPacketsToAndFromANetworkBehindAStandIn(t *testing.T) {
	v, one, two := twoLanes(t)
	payload := []byte("to the second network")

	// From the system: its one address to the stand-in.
	for _, c := range []struct{ local, shown, own, real netip.Addr }{{deviceA, peerSeen, deviceB, peerReal}, {device6A, peer6As, device6B, peer6}} {
		p := udpPacket(c.local, c.shown, 40000, 4000, payload, false)
		if got := v.outbound(p); got != two {
			t.Fatalf("a packet to %s went to %v", c.shown, got)
		}
		checkPacket(t, "to the network", p, c.own, c.real)
		// And the answer back.
		p = udpPacket(c.real, c.own, 4000, 40000, payload, false)
		if !v.inbound(two, p) {
			t.Fatal("the answer was dropped")
		}
		checkPacket(t, "from the network", p, c.shown, c.local)

		// The system refuses a packet from the stand-in and says so.
		p = icmpError(c.local, c.shown, udpPacket(c.shown, c.local, 4000, 40000, payload, false))
		if got := v.outbound(p); got != two {
			t.Fatalf("an error for %s went to %v", c.shown, got)
		}
		checkPacket(t, "error to the network", p, c.own, c.real)
		inner, _ := quoted(p)
		if from, to := packetAddrs(inner); from != c.real || to != c.own {
			t.Fatalf("the error to the network quotes %s -> %s", from, to)
		}
		// The network's device refuses a packet from this device.
		p = icmpError(c.real, c.own, udpPacket(c.own, c.real, 40000, 4000, payload, false))
		if !v.inbound(two, p) {
			t.Fatal("the error was dropped")
		}
		checkPacket(t, "error from the network", p, c.shown, c.local)
		inner, _ = quoted(p)
		if from, to := packetAddrs(inner); from != c.local || to != c.shown {
			t.Fatalf("the error from the network quotes %s -> %s", from, to)
		}
	}

	// The first network's packets pass as they are.
	p := udpPacket(peerReal, deviceA, 4000, 40000, payload, false)
	before := string(p)
	if !v.inbound(one, p) || string(p) != before {
		t.Fatal("a packet from the first network was changed or dropped")
	}
	// A stand-in nobody was given, and an address no network has a route
	// to, go nowhere.
	for _, to := range []string{"100.114.7.7", "100.115.0.1", "100.64.0.77", "192.0.2.1"} {
		if got := v.outbound(udpPacket(deviceA, netip.MustParseAddr(to), 1, 2, payload, false)); got != nil {
			t.Fatalf("a packet to %s was taken", to)
		}
	}
	// Only the network a private address belongs to may deliver from it.
	if v.inbound(two, udpPacket(netip.MustParseAddr("192.168.1.5"), deviceB, 1, 2, payload, false)) {
		t.Fatal("a packet from an address the second network has no route to was delivered")
	}
	// A device of the second network at the address the system uses for
	// itself gets a stand-in the first time it is seen, and the system is
	// told to route to the stand-ins.
	fresh := newAliases(3)
	three := &lane{e: &engine{}, alias: fresh, own: [2]netip.Addr{netip.MustParseAddr("100.64.0.9")}, routes: routesTo()}
	v.lanes, v.byBlock[3] = append(v.lanes, three), three
	p = udpPacket(deviceA, netip.MustParseAddr("100.64.0.9"), 5, 6, payload, false)
	if !v.inbound(three, p) {
		t.Fatal("dropped")
	}
	checkPacket(t, "from a device at this device's address", p, netip.MustParseAddr("100.115.0.2"), deviceA)
	select {
	case <-v.t.kick:
	default:
		t.Fatal("the first stand-in of a network did not ask for its routes")
	}
}

func TestNoNetworkSendsAsADeviceOfAnother(t *testing.T) {
	v, one, two := twoLanes(t)
	payload := []byte("who is this from")
	deliver := func(l *lane, src, dst netip.Addr) ([]byte, bool) {
		p := udpPacket(src, dst, 4000, 40000, payload, false)
		return p, v.inbound(l, p)
	}

	// The system reaches the second network's device at a stand-in. A device
	// the first network keeps at that very address is another device: it
	// arrives under a stand-in of its own network, and answers find it.
	p, ok := deliver(one, peerSeen, deviceA)
	if !ok {
		t.Fatal("a device inside the stand-in ranges was dropped")
	}
	other := netip.MustParseAddr("100.113.0.1")
	checkPacket(t, "from a device inside the stand-in ranges", p, other, deviceA)
	p = udpPacket(deviceA, other, 40000, 4000, payload, false)
	if got := v.outbound(p); got != one {
		t.Fatalf("the answer to it went to %v", got)
	}
	checkPacket(t, "the answer to it", p, deviceA, peerSeen)
	p = udpPacket(deviceA, peerSeen, 40000, 4000, payload, false)
	if got := v.outbound(p); got != two {
		t.Fatalf("the second network's device is no longer behind its stand-in: %v", got)
	}
	checkPacket(t, "to the second network's device", p, deviceB, peerReal)

	// A network with no stand-ins of its own cannot deliver from there at all.
	bare := &lane{e: &engine{}, own: [2]netip.Addr{netip.MustParseAddr("100.80.0.9")}, routes: routesTo()}
	v.lanes = append(v.lanes, bare)
	if _, ok := deliver(bare, peerSeen, deviceA); ok {
		t.Fatal("a network delivered from another network's stand-in")
	}

	// A gateway that offers a route to stand-ins does not answer for them,
	one.routes = routesTo("fd7a:115c:a1e2::/48", "100.114.0.0/16")
	if _, ok := deliver(one, peer6As, device6A); ok {
		t.Fatal("a gateway delivered from another network's IPv6 stand-in")
	}
	// and a stand-in nobody was given leads nowhere, whatever has a route
	// to that address.
	two.routes = routesTo("100.115.0.0/16", "100.114.0.0/16", "fd7a:115c:a1e9::/48")
	for _, c := range [][2]netip.Addr{{deviceA, netip.MustParseAddr("100.115.0.1")}, {deviceA, netip.MustParseAddr("100.114.7.7")}, {device6A, netip.MustParseAddr("fd7a:115c:a1e9::1")}} {
		if got := v.outbound(udpPacket(c[0], c[1], 1, 2, payload, false)); got != nil {
			t.Fatalf("a packet to %s, a stand-in nobody was given, was taken", c[1])
		}
	}
}

func TestTheMostExactRouteDecidesWhichNetwork(t *testing.T) {
	v, one, two := twoLanes(t)
	payload := []byte("behind a gateway")
	// Both networks have a gateway to the same private range; the second
	// also has a more exact route to part of it, and a range of its own.
	one.routes = routesTo("192.168.1.0/24")
	two.routes = routesTo("192.168.1.0/24", "192.168.1.128/25", "192.168.2.0/24")
	for to, want := range map[string]*lane{"192.168.1.5": one, "192.168.1.200": two, "192.168.2.7": two} {
		there := netip.MustParseAddr(to)
		own, not := deviceA, two
		if want == two {
			own, not = deviceB, one
		}
		p := udpPacket(deviceA, there, 40000, 4000, payload, false)
		if got := v.outbound(p); got != want {
			t.Fatalf("a packet to %s went to the wrong network", to)
		}
		checkPacket(t, "to "+to, p, own, there)
		// Only that network may deliver from there.
		p = udpPacket(there, own, 4000, 40000, payload, false)
		if !v.inbound(want, p) {
			t.Fatalf("the answer from %s was dropped", to)
		}
		checkPacket(t, "from "+to, p, there, deviceA)
		if v.inbound(not, udpPacket(there, not.own[0], 4000, 40000, payload, false)) {
			t.Fatalf("the other network delivered from %s", to)
		}
	}
}

// FuzzPacketsOfAnyShape gives the packet path whatever the system or a
// network could send. No packet may crash it, change length or stop being a
// valid IP packet.
func FuzzPacketsOfAnyShape(f *testing.F) {
	payload := []byte("seed")
	name := dnsmessage.MustNewName("mac.two.test.")
	question := []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}
	query, err := (&dnsmessage.Message{Header: dnsmessage.Header{ID: 7}, Questions: question}).Pack()
	if err != nil {
		f.Fatal(err)
	}
	answer, err := (&dnsmessage.Message{Header: dnsmessage.Header{ID: 7, Response: true}, Questions: question, Answers: []dnsmessage.Resource{
		{Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: peerReal.As4()}},
		{Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AAAAResource{AAAA: peer6.As16()}},
	}}).Pack()
	if err != nil {
		f.Fatal(err)
	}
	extended := udpPacket(device6A, peer6As, 40000, 4000, payload, false)
	extended[6] = 60 // destination options before the UDP header
	extended = append(extended[:40:40], append([]byte{17, 0, 1, 4, 0, 0, 0, 0}, extended[40:]...)...)
	extended[5] += 8
	for _, p := range [][]byte{
		udpPacket(deviceA, peerSeen, 40000, 4000, payload, false),
		udpPacket(peerReal, deviceB, 4000, 40000, payload, true),
		udpPacket(device6A, peer6As, 40000, 4000, payload, false),
		udpPacket(peer6, device6B, 4000, 40000, payload, false),
		extended,
		tcpPacket(deviceA, peerSeen, payload),
		tcpPacket(deviceA, nameService4, payload),
		icmpError(deviceA, peerSeen, udpPacket(peerSeen, deviceA, 4000, 40000, payload, false)),
		icmpError(peerReal, deviceB, udpPacket(deviceB, peerReal, 40000, 4000, payload, false)),
		icmpError(device6A, peer6As, udpPacket(peer6As, device6A, 4000, 40000, payload, false)),
		icmpError(peer6, device6B, udpPacket(device6B, peer6, 40000, 4000, payload, false)),
		udpPacket(deviceA, nameService4, 53000, 53, query, false),
		udpPacket(device6A, nameService6, 53000, 53, query, false),
		udpPacket(nameService4, deviceB, 53, 53000, answer, false),
		udpPacket(nameService6, device6B, 53, 53000, answer, false),
	} {
		f.Add(p)
	}
	f.Fuzz(func(t *testing.T, packet []byte) {
		if !validIPPacket(packet) {
			return
		}
		v, one, two := twoLanes(t)
		one.routes = routesTo("0.0.0.0/0", "::/0")
		two.routes = routesTo("100.64.0.0/10", "fd7a:115c:a1e0::/44", "10.0.0.0/8")
		for way, pass := range map[string]func([]byte){
			"from the system":         func(p []byte) { v.outbound(p) },
			"from the first network":  func(p []byte) { v.inbound(one, p) },
			"from the second network": func(p []byte) { v.inbound(two, p) },
		} {
			p := bytes.Clone(packet)
			pass(p)
			if len(p) != len(packet) || !validIPPacket(p) {
				t.Fatalf("%s: %x became %x", way, packet, p)
			}
		}
	})
}

func TestLookupsGoToTheNetworkTheNameBelongsTo(t *testing.T) {
	v, one, two := twoLanes(t)
	ask := func(name string, kind dnsmessage.Type) (*lane, []byte) {
		p := dnsQuery(t, deviceA, 53000, name, kind)
		return v.outbound(p), p
	}
	for name, want := range map[string]*lane{
		"mac.one.test.":             one,
		"mac.two.test.":             two,
		"MAC.Two.Test.":             two,
		"db.corp.two.test.":         two,
		"two.test.":                 two,
		"nottwo.test.":              one, // no network's name: the first
		"example.com.":              one,
		"1.0.114.100.in-addr.arpa.": two, // a stand-in's network
		"9.16.71.100.in-addr.arpa.": two, // this device's address there
		"2.0.64.100.in-addr.arpa.":  one,
	} {
		got, p := ask(name, dnsmessage.TypeA)
		if got != want {
			t.Fatalf("the lookup for %s went to the wrong network", name)
		}
		own := deviceA
		if got == two {
			own = deviceB
		}
		checkPacket(t, "lookup for "+name, p, own, nameService4)
	}
	// A network that takes every lookup gets those no network's names match.
	two.allDNS = true
	if got, _ := ask("example.com.", dnsmessage.TypeA); got != two {
		t.Fatal("a lookup for a public name did not go to the network that takes all DNS")
	}
	if got, _ := ask("mac.one.test.", dnsmessage.TypeA); got != one {
		t.Fatal("the first network's name went to the network that takes all DNS")
	}
	// What cannot be read as a lookup goes to the first network.
	if got := v.outbound(tcpPacket(deviceA, nameService4, []byte("dns over tcp"))); got != one {
		t.Fatal("a TCP packet to the name service did not go to the first network")
	}
	p := dnsQuery(t, device6A, 53001, "mac.two.test.", dnsmessage.TypeAAAA)
	if got := v.outbound(p); got != two {
		t.Fatal("an IPv6 lookup went to the wrong network")
	}
	checkPacket(t, "IPv6 lookup", p, device6B, nameService6)

	// An answer from the second network: its device under the stand-in,
	// this device under the system's address, other addresses as they are.
	name := dnsmessage.MustNewName("mac.two.test.")
	header := func(kind dnsmessage.Type) dnsmessage.ResourceHeader {
		return dnsmessage.ResourceHeader{Name: name, Type: kind, Class: dnsmessage.ClassINET}
	}
	public := netip.MustParseAddr("192.0.2.80")
	reply := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 53000, Response: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Answers: []dnsmessage.Resource{
			{Header: header(dnsmessage.TypeA), Body: &dnsmessage.AResource{A: peerReal.As4()}},
			{Header: header(dnsmessage.TypeAAAA), Body: &dnsmessage.AAAAResource{AAAA: peer6.As16()}},
			{Header: header(dnsmessage.TypeA), Body: &dnsmessage.AResource{A: deviceB.As4()}},
			{Header: header(dnsmessage.TypeA), Body: &dnsmessage.AResource{A: public.As4()}},
		},
	}
	wire, err := reply.Pack()
	if err != nil {
		t.Fatal(err)
	}
	for _, noSum := range []bool{false, true} {
		p := udpPacket(nameService4, deviceB, 53, 53000, wire, noSum)
		if !v.inbound(two, p) {
			t.Fatal("the answer was dropped")
		}
		checkPacket(t, "answer", p, nameService4, deviceA)
		var got dnsmessage.Message
		if err := got.Unpack(dnsMessage(p, false)); err != nil {
			t.Fatal(err)
		}
		want := []netip.Addr{peerSeen, peer6As, deviceA, public}
		for i, answer := range got.Answers {
			var a netip.Addr
			switch body := answer.Body.(type) {
			case *dnsmessage.AResource:
				a = netip.AddrFrom4(body.A)
			case *dnsmessage.AAAAResource:
				a = netip.AddrFrom16(body.AAAA)
			}
			if a != want[i] {
				t.Fatalf("answer %d is %s, want %s", i, a, want[i])
			}
		}
	}
	// The same answer from the first network stays as it is.
	p = udpPacket(nameService4, deviceA, 53, 53000, wire, false)
	before := string(p)
	if !v.inbound(one, p) || string(p) != before {
		t.Fatal("the first network's answer was changed")
	}
}
