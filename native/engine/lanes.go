package main

import (
	"net/netip"
	"slices"
	"strings"
)

// The packet path of a tunnel that carries several networks.
//
// The system has one tunnel interface, with one address of each family, and
// sends every packet for any of the networks into it. Each network has its
// own engine, which knows this device by the address that network gave it.
// So for each packet from the system the tunnel picks the network and makes
// the packet look as that network expects, and it undoes that for each
// packet back:
//
//   - This device's address. The system uses one, local: the address the
//     first network gave. For another network the tunnel puts that network's
//     own address in its place.
//   - The network. The one with the most exact route to the destination, as
//     the system itself would choose; the earlier network when two are as
//     exact. So a device address two networks share, or a private range two
//     gateways offer, goes to the network connected first.
//   - Stand-ins. A device whose address an earlier network also uses is
//     reached under a stand-in address (rewrite.go). The network's name
//     service answers with it and the device list shows it. The stand-in
//     ranges hold nothing else on this device: a packet reaches the system
//     from one of their addresses only as the sending network's stand-in
//     for the device that sent it, so no network can send as a device of
//     another.
//   - The name service. Every network has its own at the same address
//     (100.100.100.100). A lookup goes to the network whose names it asks
//     for; lookups for other names go to the network that takes all DNS, if
//     one does, or else to the first.
//
// A network alone needs none of this: its packets pass as they are.

// lane is one connected network on the packet path. A lane never changes;
// the tunnel makes new ones when what a network reported changes.
type lane struct {
	e     *engine
	dev   *packetDevice
	alias *aliases // nil until the network has its place in the store
	own   [2]netip.Addr
	// routes reports how exact the network's route to an address is, in
	// bits, when it has one (engine.routeTo).
	routes  func(netip.Addr) (bits int, ok bool)
	domains []string
	allDNS  bool
}

// routeTo reports how exact this network's route to a is, in bits, when it
// has one. The network's own address for this device is not a way to reach
// anything.
func (e *engine) routeTo(a netip.Addr) (bits int, ok bool) {
	lb := e.live.Load()
	if lb == nil {
		return 0, false
	}
	match, ok := lb.PeerForIP(a)
	if !ok || match.IsSelf {
		return 0, false
	}
	return match.Route.Bits(), true
}

// view is the packet path's picture of the tunnel: its networks in order,
// and this device's address on the system's side for IPv4 and IPv6.
type view struct {
	t       *tunnel
	lanes   []*lane
	local   [2]netip.Addr
	plain   bool // one network that needs no change to any packet
	byBlock [standInBlocks + 1]*lane
}

// family indexes an address's family: 0 for IPv4, 1 for IPv6.
func family(a netip.Addr) int {
	if a.Is4() {
		return 0
	}
	return 1
}

func (v *view) laneOf(e *engine) *lane {
	for _, l := range v.lanes {
		if l.e == e {
			return l
		}
	}
	return nil
}

// owner returns the network that reaches a: the one with the most exact
// route to it, the earliest of equals.
func (v *view) owner(a netip.Addr) *lane {
	var best *lane
	bits := -1
	for _, l := range v.lanes {
		if n, ok := l.routes(a); ok && n > bits {
			best, bits = l, n
		}
	}
	return best
}

// taken reports whether a, the address of a device in l's network, means
// something else on this device: this device itself, a stand-in, or a
// device of a network connected before l's.
func (v *view) taken(l *lane, a netip.Addr) bool {
	if a == v.local[family(a)] {
		return true
	}
	// A device its network keeps inside the stand-in ranges has a stand-in
	// of its own, whichever network came first.
	if _, standIn := standInBlock(a); standIn {
		return true
	}
	for _, earlier := range v.lanes {
		if earlier == l {
			return false
		}
		if n, ok := earlier.routes(a); ok && n == a.BitLen() {
			return true
		}
	}
	return false
}

// shown returns the address this device uses for a, an address in l's
// network: its own address for this device becomes the local one, a device
// whose address is taken gets its stand-in, and anything else stays.
func (v *view) shown(l *lane, a netip.Addr) netip.Addr {
	if !inNetworkRange(a) {
		return a
	}
	if a == l.own[family(a)] {
		if local := v.local[family(a)]; local.IsValid() {
			return local
		}
		return a
	}
	if l.alias == nil {
		return a
	}
	if standIn, ok := l.alias.current(a); ok {
		return standIn
	}
	if !v.taken(l, a) {
		return a
	}
	standIn, first, ok := l.alias.use(a)
	if !ok {
		return a
	}
	if first {
		// The system needs the route to this network's stand-ins.
		v.t.wake()
	}
	return standIn
}

// behind returns the network and the network's own address that dst, a
// destination the system used, stands for, when dst is a stand-in.
func (v *view) behind(dst netip.Addr) (*lane, netip.Addr, bool) {
	block, ok := standInBlock(dst)
	if !ok {
		return nil, netip.Addr{}, false
	}
	l := v.byBlock[block]
	if l == nil || l.alias == nil {
		return nil, netip.Addr{}, false
	}
	own, ok := l.alias.ownAddress(dst)
	return l, own, ok
}

// standsFor reports whether a is l's stand-in for own, an address of l's
// network.
func (v *view) standsFor(l *lane, a, own netip.Addr) bool {
	of, real, ok := v.behind(a)
	return ok && of == l && real == own
}

// forLookup picks the network whose name service a packet to the shared
// name service address is for.
func (v *view) forLookup(p []byte) *lane {
	name, ok := queriedName(p)
	if !ok {
		// Not a UDP lookup: DNS over TCP, or another of the name service's
		// ports. Those cannot be told apart by name here.
		return v.lanes[0]
	}
	if a, ok := reverseAddress(name); ok {
		if l, _, ok := v.behind(a); ok {
			return l
		}
		for _, l := range v.lanes {
			if a == l.own[family(a)] {
				return l
			}
		}
		if l := v.owner(a); l != nil {
			return l
		}
	}
	var best *lane
	longest := -1
	for _, l := range v.lanes {
		for _, domain := range l.domains {
			if len(domain) > longest && (name == domain || strings.HasSuffix(name, "."+domain)) {
				best, longest = l, len(domain)
			}
		}
	}
	if best != nil {
		return best
	}
	for _, l := range v.lanes {
		if l.allDNS {
			return l
		}
	}
	return v.lanes[0]
}

// outbound picks the network for a packet from the system and makes the
// packet look as that network expects. It returns nil for a packet no
// network takes.
func (v *view) outbound(p []byte) *lane {
	src, dst := packetAddrs(p)
	f := family(dst)
	l, real, standIn := v.behind(dst)
	_, ranged := standInBlock(dst)
	switch {
	case standIn:
	case ranged:
		// A stand-in nobody was given. What a network keeps at such an
		// address is reached under its own stand-in.
		return nil
	case isNameService(dst):
		l, real = v.forLookup(p), dst
	default:
		l, real = v.owner(dst), dst
	}
	if l == nil {
		return nil
	}
	local, own := v.local[f], l.own[f]
	differs := own.IsValid() && local.IsValid() && own != local
	if real != dst {
		setAddress(p, false, real)
	}
	if differs && src == local {
		setAddress(p, true, own)
	}
	// An error the system reports about a packet from this network quotes
	// that packet as the system saw it.
	if inner, sum := quoted(p); inner != nil {
		from, to := packetAddrs(inner)
		if differs && to == local {
			setQuoted(inner, sum, false, own)
		}
		if of, own, ok := v.behind(from); ok && of == l {
			setQuoted(inner, sum, true, own)
		}
	}
	return l
}

// inbound makes a packet from l's network look as the system expects. It
// reports false for a packet the system must not get: one from an address
// that, on this device, another network answers for or a stand-in has.
func (v *view) inbound(l *lane, p []byte) bool {
	src, dst := packetAddrs(p)
	f := family(dst)
	local, own := v.local[f], l.own[f]
	differs := own.IsValid() && local.IsValid() && own != local
	switch {
	case isNameService(src):
		v.answers(l, p)
	case inNetworkRange(src):
		shown := v.shown(l, src)
		// The system takes an address in the stand-in ranges for the device
		// it stands for. Only that device's network may send from it.
		if _, standIn := standInBlock(shown); standIn && !v.standsFor(l, shown, src) {
			return false
		}
		if shown != src {
			setAddress(p, true, shown)
		}
	default:
		// From behind a gateway or an exit node. Only the network this
		// device sends that address's packets to may answer for it, and no
		// gateway answers for a stand-in.
		if _, standIn := standInBlock(src); standIn || v.owner(src) != l {
			return false
		}
	}
	if differs && dst == own {
		setAddress(p, false, local)
	}
	// An error from the network quotes a packet this device sent, as the
	// network saw it.
	if inner, sum := quoted(p); inner != nil {
		from, to := packetAddrs(inner)
		if differs && from == own {
			setQuoted(inner, sum, true, local)
		}
		if inNetworkRange(to) {
			if shown := v.shown(l, to); shown != to {
				setQuoted(inner, sum, false, shown)
			}
		}
	}
	return true
}

// answers puts, in a DNS answer from l's name service, the addresses this
// device uses in place of the network's own.
func (v *view) answers(l *lane, p []byte) {
	msg := dnsMessage(p, false)
	if msg == nil {
		return
	}
	answeredAddresses(msg, func(address []byte, off int) {
		a, _ := netip.AddrFromSlice(address)
		shown := v.shown(l, a)
		if shown == a {
			return
		}
		old := slices.Clone(address)
		copy(address, shown.AsSlice())
		// The UDP header before the message has an even length, so the
		// message's offsets and the datagram's are even together.
		adjustTransport(p, old, address, off%2 == 1)
	})
}
