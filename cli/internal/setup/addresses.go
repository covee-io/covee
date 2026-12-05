package setup

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"

	"covee.io/cli/internal/record"
)

// A new network gets its own range of device addresses, so that a device
// connected to several networks at once meets no address twice. The range is
// a /20 of 100.64.0.0/10 (4,094 devices) and a /64 of fd7a:115c:a1e0::/48,
// the only addresses the apps accept for devices. The server checks the range
// again when it prepares the network (address_range in scripts/deploy.py).

// avoidedV4 are the parts of 100.64.0.0/10 a new network's range stays out of.
var avoidedV4 = []netip.Prefix{
	// Networks without a range of their own count up from 100.64.0.1.
	netip.MustParsePrefix("100.64.0.0/20"),
	// The name service answers at 100.100.100.100.
	netip.MustParsePrefix("100.100.100.0/24"),
	// The Mac and iPhone apps take stand-in addresses from here when two
	// networks a device is connected to hand out the same ones. It also holds
	// 100.115.92.0/23, which devices leave to ChromeOS.
	netip.MustParsePrefix("100.112.0.0/12"),
}

// avoidedV6 are the /64 ranges of fd7a:115c:a1e0::/48, named by their fourth
// group, that a new network's range is never one of: 0 holds the name service
// (fd7a:115c:a1e0::53) and the devices of networks without a range of their
// own; devices keep b1a for IPv4 routes carried over IPv6, ab12 for IPv4
// addresses written as IPv6 and efe3 for short-lived devices.
var avoidedV6 = []uint16{0x0000, 0x0b1a, 0xab12, 0xefe3}

// newAddressRange picks a new network's address range at random.
func newAddressRange(random io.Reader) (*record.AddressRange, error) {
	draw := func() (uint16, error) {
		var b [2]byte
		if _, err := io.ReadFull(random, b[:]); err != nil {
			return 0, fmt.Errorf("choosing the network's address range: %w", err)
		}
		return binary.BigEndian.Uint16(b[:]), nil
	}
	out := &record.AddressRange{}
	for out.V4 == "" {
		n, err := draw()
		if err != nil {
			return nil, err
		}
		// The ten bits after 100.64.0.0/10 number its /20 ranges.
		n &= 0x3ff
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64 | byte(n>>4), byte(n << 4), 0}), 20)
		if !slices.ContainsFunc(avoidedV4, p.Overlaps) {
			out.V4 = p.String()
		}
	}
	for out.V6 == "" {
		n, err := draw()
		if err != nil {
			return nil, err
		}
		if !slices.Contains(avoidedV6, n) {
			out.V6 = netip.PrefixFrom(netip.AddrFrom16([16]byte{0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0, byte(n >> 8), byte(n)}), 64).String()
		}
	}
	return out, nil
}

// checkAddressRange checks that a range read from a backup is an IPv4 and an
// IPv6 range. Whether a network may use it is the server's decision.
func checkAddressRange(v4, v6 string) error {
	p4, err4 := netip.ParsePrefix(v4)
	p6, err6 := netip.ParsePrefix(v6)
	if err4 != nil || err6 != nil || !p4.Addr().Is4() || !p6.Addr().Is6() || p6.Addr().Is4In6() {
		return errors.New("it must hold an IPv4 and an IPv6 range, such as 100.72.16.0/20 and fd7a:115c:a1e0:1f2e::/64")
	}
	return nil
}
