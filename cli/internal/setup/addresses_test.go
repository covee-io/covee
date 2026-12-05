package setup

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// draws is what newAddressRange reads: two bytes for each number.
func draws(numbers ...uint16) *bytes.Reader {
	var b []byte
	for _, n := range numbers {
		b = append(b, byte(n>>8), byte(n))
	}
	return bytes.NewReader(b)
}

func TestANewNetworksRangeStaysOutOfAddressesWithAnotherUse(t *testing.T) {
	// Each IPv4 draw numbers a /20 of 100.64.0.0/10. The first six fall on
	// addresses with another use and must be drawn again; so must the first
	// four IPv6 draws.
	got, err := newAddressRange(draws(
		0x0000,        // 100.64.0.0/20: networks without their own range count up from 100.64.0.1
		0x0246,        // 100.100.96.0/20 holds the name service, 100.100.100.100
		0x0300,        // 100.112.0.0/20, the start of the apps' stand-in addresses
		0x0335,        // 100.115.80.0/20 holds the ChromeOS range 100.115.92.0/23
		0x03ff,        // 100.127.240.0/20, the end of the stand-in addresses
		0xfc00|0x0300, // only the low ten bits count: 100.112.0.0/20 again
		0x0081,        // 100.72.16.0/20
		0x0000, 0x0b1a, 0xab12, 0xefe3, 0x1f2e))
	if err != nil || got.V4 != "100.72.16.0/20" || got.V6 != "fd7a:115c:a1e0:1f2e::/64" {
		t.Fatalf("got %+v, %v", got, err)
	}

	// Every /20 setup can pick, and every /64.
	all, standIns := netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("100.112.0.0/12")
	others := []netip.Prefix{netip.MustParsePrefix("100.64.0.0/20"), netip.MustParsePrefix("100.100.100.0/24"), netip.MustParsePrefix("100.115.92.0/23")}
	picked := map[string]bool{}
	for n := uint16(0); n < 1024; n++ {
		got, err := newAddressRange(draws(n, 0x0081, 0x1f2e, 0x1f2e))
		if err != nil {
			t.Fatal(err)
		}
		p := netip.MustParsePrefix(got.V4)
		if p.Bits() != 20 || p != p.Masked() || !all.Contains(p.Addr()) || p.Overlaps(standIns) {
			t.Fatalf("draw %d gave %s", n, p)
		}
		for _, other := range others {
			if p.Overlaps(other) {
				t.Fatalf("draw %d gave %s, which overlaps %s", n, p, other)
			}
		}
		picked[got.V4] = true
	}
	// 1,024 ranges, less the 256 of the stand-in addresses, the first one and the name service's.
	if len(picked) != 766 {
		t.Fatalf("setup can pick %d IPv4 ranges, expected 766", len(picked))
	}
	whole := netip.MustParsePrefix("fd7a:115c:a1e0::/48")
	kept := []netip.Prefix{netip.MustParsePrefix("fd7a:115c:a1e0::/64"), netip.MustParsePrefix("fd7a:115c:a1e0:b1a::/64"),
		netip.MustParsePrefix("fd7a:115c:a1e0:ab12::/64"), netip.MustParsePrefix("fd7a:115c:a1e0:efe3::/64")}
	picked = map[string]bool{}
	for n := 0; n < 1<<16; n++ {
		got, err := newAddressRange(draws(0x0081, uint16(n), 0x1f2e))
		if err != nil {
			t.Fatal(err)
		}
		p := netip.MustParsePrefix(got.V6)
		if p.Bits() != 64 || p != p.Masked() || !whole.Contains(p.Addr()) {
			t.Fatalf("draw %#x gave %s", n, p)
		}
		for _, k := range kept {
			if p == k {
				t.Fatalf("draw %#x gave %s, which devices keep for another use", n, p)
			}
		}
		picked[got.V6] = true
	}
	if len(picked) != 1<<16-4 {
		t.Fatalf("setup can pick %d IPv6 ranges, expected %d", len(picked), 1<<16-4)
	}
}

func TestNewNetworksGetDifferentRanges(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 64; i++ {
		r, err := newAddressRange(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		seen[r.V4+" "+r.V6] = true
	}
	// 64 draws from 766 x 65,532 ranges repeat about once in 25,000 runs of
	// this test; a fixed or badly narrowed choice repeats every time.
	if len(seen) < 63 {
		t.Fatalf("64 new networks got only %d different ranges", len(seen))
	}
	if _, err := newAddressRange(draws(0x0081)); err == nil {
		t.Fatal("a random source that runs dry must be an error, not a half-chosen range")
	}
}

func TestCheckAddressRange(t *testing.T) {
	if err := checkAddressRange("100.72.16.0/20", "fd7a:115c:a1e0:1f2e::/64"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][2]string{{"", ""}, {"100.72.16.0", "fd7a:115c:a1e0:1f2e::/64"}, {"fd7a:115c:a1e0:1f2e::/64", "100.72.16.0/20"},
		{"100.72.16.0/20", "::ffff:100.72.16.0/116"}, {"100.72.16.0/20", "everything"}} {
		if err := checkAddressRange(bad[0], bad[1]); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// serverRange is the address_range in the settings the server prepares the
// network from, as JSON; "null" when they have none.
func serverRange(t *testing.T, h *harness) string {
	t.Helper()
	var spec map[string]any
	if err := json.Unmarshal([]byte(h.file(t, "/srv/covee/deployment.json")), &spec); err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(spec["address_range"])
	return string(got)
}

func TestSetupGivesANewNetworkARangeOfItsOwnAndKeepsIt(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if err := os.WriteFile(filepath.Join(h.state, "fail-build"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	h.env.Ask = h.answers(nil)
	if err := Run(ctx, h.env, Options{Network: "home"}); err == nil {
		t.Fatal("the build was meant to fail")
	}
	n, err := h.env.Records.Load("home")
	if err != nil || n.AddressRange == nil {
		t.Fatalf("a new network has no address range in its record: %+v, %v", n, err)
	}
	chosen := *n.AddressRange
	if err := checkAddressRange(chosen.V4, chosen.V6); err != nil {
		t.Fatalf("%+v: %v", chosen, err)
	}
	want := `{"v4":"` + chosen.V4 + `","v6":"` + chosen.V6 + `"}`
	if got := serverRange(t, h); got != want {
		t.Fatalf("the server would prepare the network with %s, the record says %s", got, want)
	}
	if line := "  • Devices get addresses in " + chosen.V4 + " and " + chosen.V6 + ", a range of this network's own\n"; !strings.Contains(h.out.String(), line) {
		t.Fatalf("the summary does not say which addresses devices get:\n%s", h.out)
	}

	// Setup continues, with a newer CLI that copies the settings again: the range stays the one chosen first.
	os.Remove(filepath.Join(h.state, "fail-build"))
	h.env.Archive = func() ([]byte, string, error) { return []byte("payload v2"), "fedcba9876543210fedcba9876543210", nil }
	h.env.Ask = h.answers(nil)
	if err := Run(ctx, h.env, Options{Network: "home"}); err != nil {
		t.Fatalf("resume failed: %v\n%s", err, h.out)
	}
	if n, _ = h.env.Records.Load("home"); n.AddressRange == nil || *n.AddressRange != chosen || serverRange(t, h) != want {
		t.Fatalf("continuing setup changed the range from %+v: record %+v, server %s", chosen, n.AddressRange, serverRange(t, h))
	}
	calls, _ := os.ReadFile(filepath.Join(h.state, "deploy-calls"))
	if !strings.Contains(string(calls), "prepare") {
		t.Fatalf("the network was not prepared: %s", calls)
	}

	h.out.Reset()
	if err := Status(ctx, h.env, "home"); err != nil || !strings.Contains(h.out.String(), "  Device addresses: "+chosen.V4+" and "+chosen.V6+", this network's own range\n") {
		t.Fatalf("status: %v\n%s", err, h.out)
	}

	// An update copies the settings to the server again, with the same range.
	h.env.Archive = func() ([]byte, string, error) { return []byte("payload v3"), "aaaabbbbccccddddeeeeffff00001111", nil }
	if err := Update(ctx, h.env, "home"); err != nil {
		t.Fatalf("update: %v\n%s", err, h.out)
	}
	if n, _ = h.env.Records.Load("home"); n.AddressRange == nil || *n.AddressRange != chosen || serverRange(t, h) != want {
		t.Fatalf("the update changed the range from %+v: record %+v, server %s", chosen, n.AddressRange, serverRange(t, h))
	}
}

func TestANetworkSetUpWithoutItsOwnRangeNeverGetsOne(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if err := os.WriteFile(filepath.Join(h.state, "fail-build"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	h.env.Ask = h.answers(nil)
	if err := Run(ctx, h.env, Options{Network: "home"}); err == nil {
		t.Fatal("the build was meant to fail")
	}
	// The record as a CLI from before networks had their own ranges wrote it.
	n, _ := h.env.Records.Load("home")
	n.AddressRange = nil
	if err := h.env.Records.Save(n); err != nil {
		t.Fatal(err)
	}

	// This CLI finishes that setup, then updates the network.
	os.Remove(filepath.Join(h.state, "fail-build"))
	h.env.Archive = func() ([]byte, string, error) { return []byte("payload v2"), "fedcba9876543210fedcba9876543210", nil }
	h.env.Ask = h.answers(nil)
	if err := Run(ctx, h.env, Options{Network: "home"}); err != nil {
		t.Fatalf("resume failed: %v\n%s", err, h.out)
	}
	if n, _ = h.env.Records.Load("home"); n.AddressRange != nil || serverRange(t, h) != "null" {
		t.Fatalf("finishing the setup gave the network a range: record %+v, server %s", n.AddressRange, serverRange(t, h))
	}
	h.env.Archive = func() ([]byte, string, error) { return []byte("payload v3"), "aaaabbbbccccddddeeeeffff00001111", nil }
	if err := Update(ctx, h.env, "home"); err != nil {
		t.Fatalf("update: %v\n%s", err, h.out)
	}
	if n, _ = h.env.Records.Load("home"); n.AddressRange != nil || serverRange(t, h) != "null" {
		t.Fatalf("the update gave the network a range: record %+v, server %s", n.AddressRange, serverRange(t, h))
	}
	h.out.Reset()
	if err := Status(ctx, h.env, "home"); err != nil || strings.Contains(h.out.String(), "Device addresses") {
		t.Fatalf("status: %v\n%s", err, h.out)
	}
}

func TestRestoreKeepsTheAddressesTheBackedUpNetworkHad(t *testing.T) {
	// A backup of a network with its own range.
	h := newHarness(t)
	own := map[string]any{"v4": "100.72.16.0/20", "v6": "fd7a:115c:a1e0:1f2e::/64"}
	if err := restoreBackupOf(t, h, map[string]any{"address_range": own}, nil); err != nil {
		t.Fatalf("restore: %v\n%s", err, h.out)
	}
	n, _ := h.env.Records.Load("home")
	if n.AddressRange == nil || n.AddressRange.V4 != "100.72.16.0/20" || n.AddressRange.V6 != "fd7a:115c:a1e0:1f2e::/64" {
		t.Fatalf("the record did not take the backup's range: %+v", n.AddressRange)
	}
	if got := serverRange(t, h); got != `{"v4":"100.72.16.0/20","v6":"fd7a:115c:a1e0:1f2e::/64"}` {
		t.Fatalf("the server's settings have the range %s", got)
	}
	if out := h.out.String(); !strings.Contains(out, "    Devices keep their addresses, in the network's own range 100.72.16.0/20 and fd7a:115c:a1e0:1f2e::/64\n") || strings.Contains(out, "Devices get addresses") {
		t.Fatalf("the summary does not say that devices keep their addresses:\n%s", out)
	}

	// A backup of a network without one: it must not be given a new range,
	// which its devices' addresses would lie outside.
	h = newHarness(t)
	if err := restoreBackupOf(t, h, nil, nil); err != nil {
		t.Fatalf("restore: %v\n%s", err, h.out)
	}
	if n, _ = h.env.Records.Load("home"); n.AddressRange != nil || serverRange(t, h) != "null" {
		t.Fatalf("a restored network without its own range was given one: record %+v, server %s", n.AddressRange, serverRange(t, h))
	}
	if out := h.out.String(); strings.Contains(out, "Devices keep their addresses") || strings.Contains(out, "Devices get addresses") {
		t.Fatalf("the summary names a range the network does not have:\n%s", out)
	}

	// A backup whose range is unreadable is refused before anything changes.
	h = newHarness(t)
	err := restoreBackupOf(t, h, map[string]any{"address_range": map[string]any{"v4": "100.72.16.0/20", "v6": "everything"}}, nil)
	if err == nil || !strings.Contains(err.Error(), "the backup's address range") {
		t.Fatalf("expected the backup's range to be refused, got %v", err)
	}
	if _, err := h.env.Records.Load("home"); err == nil {
		t.Fatal("a refused backup left a record")
	}
}
