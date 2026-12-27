package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/logger"
)

// These tests put one device on several networks at once: real coordination,
// WireGuard and relays against local test servers, one coordinator and relay
// for each network. As in dataplane_test.go, no Apple VPN is installed.

// testNetwork is a coordinator with its own relay and name service. The
// test coordinator numbers every network's devices from 100.64.0.1, as
// Covee networks set up before each had its own range do.
type testNetwork struct {
	control *testcontrol.Server
	url     string
}

// onlyControl keeps requests that are not the engine's away from a test
// coordinator, which panics on a path it does not know.
func onlyControl(control http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/info" || strings.Contains(r.URL.Path, "models") {
			http.NotFound(w, r)
			return
		}
		control.ServeHTTP(w, r)
	})
}

func newTestNetwork(t *testing.T, domain string) *testNetwork {
	t.Helper()
	relay := integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	control := &testcontrol.Server{DERPMap: relay, DNSConfig: &tailcfg.DNSConfig{Proxied: true}, MagicDNSDomain: domain, Logf: logger.Discard}
	control.HTTPTestServer = httptest.NewServer(onlyControl(control))
	t.Cleanup(control.HTTPTestServer.Close)
	return &testNetwork{control: control, url: control.HTTPTestServer.URL}
}

// peer joins another device to the network and returns it with its address.
func (n *testNetwork) peer(t *testing.T, name string) (*engine, netip.Addr) {
	t.Helper()
	e := startTestEngine(t, n.control, name, make(chan networkSettings, 1))
	st := waitStatus(t, e, name+" joining its network", func(st *ipnstate.Status) bool {
		return st.BackendState == "Running" && len(st.TailscaleIPs) > 0
	})
	return e, st.TailscaleIPs[0]
}

func (n *testNetwork) config(hostname string) networkConfig {
	return networkConfig{ControlURL: n.url, Hostname: hostname, AcceptRoutes: true}
}

// device is a tunnel with the app's side of it: it takes the tunnel's
// events, acknowledges network settings as the system would apply them, and
// reads the packets the tunnel gives the system.
type device struct {
	t        *testing.T
	tun      *tunnel
	mu       sync.Mutex
	settings []networkSettings
	status   tunnelStatus
	problems []string
	packets  chan []byte
}

func newDevice(t *testing.T, state *savedState, networks ...networkConfig) *device {
	t.Helper()
	d := &device{t: t, packets: make(chan []byte, 512)}
	d.tun = newTunnel(tunnelConfig{Networks: networks, RequireNetworkAck: true}, state.store(t))
	t.Cleanup(d.tun.stop)
	go func() {
		for {
			raw, code := d.tun.nextEvent(maxEventBytes + 1)
			if code == codeClosed {
				return
			}
			if code <= 0 {
				continue
			}
			var kind struct {
				Type string `json:"type"`
			}
			if json.Unmarshal(raw, &kind) != nil {
				continue
			}
			d.mu.Lock()
			switch kind.Type {
			case "network":
				var event struct {
					Network networkSettings `json:"network"`
				}
				if json.Unmarshal(raw, &event) == nil {
					d.settings = append(d.settings, event.Network)
					d.tun.acknowledge(event.Network.Generation, "")
				}
			case "status":
				var event struct {
					Status tunnelStatus `json:"status"`
				}
				if json.Unmarshal(raw, &event) == nil {
					d.status = event.Status
				}
			case "error":
				d.problems = append(d.problems, string(raw))
			}
			d.mu.Unlock()
		}
	}()
	go func() {
		for {
			p, code := d.tun.readPacket(maxPacketBytes + 1)
			if code == codeClosed {
				return
			}
			if code > 0 {
				select {
				case d.packets <- p:
				default:
				}
			}
		}
	}()
	return d
}

func (d *device) start() *device {
	d.t.Helper()
	if err := d.tun.start(); err != nil {
		d.t.Fatal(err)
	}
	return d
}

// await waits for a status the app would get.
func (d *device) await(what string, ok func(tunnelStatus) bool) tunnelStatus {
	d.t.Helper()
	deadline := time.Now().Add(40 * time.Second)
	for {
		d.mu.Lock()
		status, problems := d.status, slices.Clone(d.problems)
		d.mu.Unlock()
		if ok(status) {
			return status
		}
		if time.Now().After(deadline) {
			raw, _ := json.MarshalIndent(status, "", "  ")
			d.t.Fatalf("%s: never happened. Problems: %v\nLast status: %s", what, problems, raw)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// applied waits for system settings the tunnel asked for, and returns them.
func (d *device) applied(what string, ok func(networkSettings) bool) networkSettings {
	d.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		d.mu.Lock()
		var last networkSettings
		if len(d.settings) > 0 {
			last = d.settings[len(d.settings)-1]
		}
		d.mu.Unlock()
		if ok(last) {
			return last
		}
		if time.Now().After(deadline) {
			d.t.Fatalf("%s: the system's settings never were so. Last: %+v", what, last)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (d *device) connection(status tunnelStatus, n *testNetwork) connectionStatus {
	d.t.Helper()
	for _, c := range status.Connections {
		if c.ControlURL == n.url {
			return c
		}
	}
	d.t.Fatalf("the status has no connection to %s", n.url)
	return connectionStatus{}
}

// engineOf is the engine the tunnel runs for a network.
func (d *device) engineOf(n *testNetwork) *engine {
	d.t.Helper()
	d.tun.mu.Lock()
	defer d.tun.mu.Unlock()
	if m := d.tun.find(n.url); m != nil && m.e != nil {
		return m.e
	}
	d.t.Fatalf("the tunnel runs no engine for %s", n.url)
	return nil
}

func udpPort(p []byte) uint16 {
	proto, off, ok := transport(p)
	if !ok || proto != 17 || len(p) < off+8 {
		return 0
	}
	return binary.BigEndian.Uint16(p[off+2:])
}

// reach sends p from the system into the tunnel until peer's system gets a
// UDP packet for port, and returns that packet.
func (d *device) reach(peer *engine, p []byte, port uint16) []byte {
	d.t.Helper()
	return exchange(d.t, func() error { return d.tun.submit(p) }, peer.tun.incoming, port)
}

// hear sends p from peer's system until this device's system gets a UDP
// packet for port, and returns that packet.
func (d *device) hear(peer *engine, p []byte, port uint16) []byte {
	d.t.Helper()
	return exchange(d.t, func() error { return peer.tun.inject(p) }, d.packets, port)
}

func exchange(t *testing.T, send func() error, got <-chan []byte, port uint16) []byte {
	t.Helper()
	retry := time.NewTicker(100 * time.Millisecond)
	defer retry.Stop()
	timeout := time.NewTimer(20 * time.Second)
	defer timeout.Stop()
	if err := send(); err != nil {
		t.Fatal(err)
	}
	for {
		select {
		case <-retry.C:
			if err := send(); err != nil && !errors.Is(err, errQueueFull) {
				t.Fatal(err)
			}
		case p := <-got:
			if udpPort(p) == port {
				return p
			}
		case <-timeout.C:
			t.Fatalf("no packet for port %d arrived", port)
		}
	}
}

// lookup asks the name service at the shared address, as the system would,
// and returns the addresses in the answer.
func (d *device) lookup(src netip.Addr, port uint16, name string, kind dnsmessage.Type) []netip.Addr {
	d.t.Helper()
	query := dnsQuery(d.t, src, port, name, kind)
	p := exchange(d.t, func() error { return d.tun.submit(query) }, d.packets, port)
	from, to := packetAddrs(p)
	checkPacket(d.t, "answer for "+name, p, from, to)
	if !isNameService(from) || to != src {
		d.t.Fatalf("the answer for %s goes %s -> %s", name, from, to)
	}
	var reply dnsmessage.Message
	if err := reply.Unpack(dnsMessage(p, false)); err != nil || reply.ID != port {
		d.t.Fatalf("the answer for %s is not one: %v", name, err)
	}
	var out []netip.Addr
	for _, answer := range reply.Answers {
		switch body := answer.Body.(type) {
		case *dnsmessage.AResource:
			out = append(out, netip.AddrFrom4(body.A))
		case *dnsmessage.AAAAResource:
			out = append(out, netip.AddrFrom16(body.AAAA))
		}
	}
	return out
}

func nothingFor(t *testing.T, what string, got <-chan []byte, port uint16) {
	t.Helper()
	for {
		select {
		case p := <-got:
			if udpPort(p) == port {
				t.Fatalf("%s got a packet for port %d", what, port)
			}
		default:
			return
		}
	}
}

func isolated(t *testing.T) {
	t.Helper()
	netns.SetEnabled(false) // process-local socket binding; no host routes changed
	t.Cleanup(func() { netns.SetEnabled(true) })
}

func TestOneDeviceOnTwoNetworksAtOnce(t *testing.T) {
	isolated(t)
	one, two := newTestNetwork(t, "one.test"), newTestNetwork(t, "two.test")
	peerOne, peerOneAt := one.peer(t, "peer-one")
	peerTwo, peerTwoAt := two.peer(t, "peer-two")
	// A third device takes, in network two, the address this device will
	// have in network one.
	_, fillerAt := two.peer(t, "filler")
	if peerOneAt != peerTwoAt {
		t.Fatalf("the networks gave their first devices different addresses, %s and %s; this test needs a clash", peerOneAt, peerTwoAt)
	}

	d := newDevice(t, &savedState{}, one.config("device"), two.config("device")).start()
	shownTwo, shownFiller := netip.MustParseAddr("100.114.0.1"), netip.MustParseAddr("100.114.0.2")
	status := d.await("both networks running, network two's devices under stand-ins", func(s tunnelStatus) bool {
		if len(s.Connections) != 2 || s.Connections[0].BackendState != "Running" || s.Connections[1].BackendState != "Running" {
			return false
		}
		if len(s.Connections[0].Peers) != 1 || len(s.Connections[1].Peers) != 2 {
			return false
		}
		for _, peer := range s.Connections[1].Peers {
			if len(peer.NetworkIPs) == 0 {
				return false
			}
		}
		return true
	})
	if status.BackendState != "Running" || len(status.Peers) != 0 {
		t.Fatalf("the whole tunnel's status: %s with %d peers", status.BackendState, len(status.Peers))
	}
	first, second := d.connection(status, one), d.connection(status, two)
	inOne, inTwo := netip.MustParseAddr(first.IPs[0]), netip.MustParseAddr(second.IPs[0])
	if inOne != fillerAt || inTwo == inOne {
		t.Fatalf("this device is %s in network one and %s in network two; the test needs them to differ and the first to be taken in network two (%s)", inOne, inTwo, fillerAt)
	}
	if first.StandIns || first.Peers[0].IPs[0] != peerOneAt.String() || len(first.Peers[0].NetworkIPs) != 0 {
		t.Fatalf("the first network's device is not shown under its own address: %+v", first.Peers[0])
	}
	if !second.StandIns {
		t.Fatal("the second network does not say it uses stand-ins")
	}
	for _, peer := range second.Peers {
		want := shownTwo
		if strings.HasPrefix(peer.Name, "filler") {
			want = shownFiller
		}
		if peer.IPs[0] != want.String() || !slices.Contains(peer.NetworkIPs, peerTwoAt.String()) && !slices.Contains(peer.NetworkIPs, fillerAt.String()) {
			t.Fatalf("%s is shown at %v (its own %v), want %s", peer.Name, peer.IPs, peer.NetworkIPs, want)
		}
	}
	if len(status.IPs) != 2 || status.IPs[0] != inOne.String() {
		t.Fatalf("the tunnel's own addresses are %v, want the first network's (%s)", status.IPs, inOne)
	}
	local6 := netip.MustParseAddr(status.IPs[1])

	// The system gets one address of each family, routes for both networks
	// and the stand-ins, and both networks' names.
	n := d.applied("routes to the stand-ins", func(n networkSettings) bool { return slices.Contains(n.Routes, "100.114.0.0/16") })
	if !slices.Equal(n.Addresses, []string{inOne.String() + "/32", local6.String() + "/128"}) {
		t.Fatalf("tunnel addresses %v", n.Addresses)
	}
	for _, want := range []string{"fd7a:115c:a1e2::/48", "100.100.100.100/32"} {
		if !slices.Contains(n.Routes, want) {
			t.Fatalf("routes %v lack %s", n.Routes, want)
		}
	}
	if slices.Contains(n.Routes, "100.113.0.0/16") {
		t.Fatalf("routes %v have stand-ins for the first network, which needs none", n.Routes)
	}
	for _, domain := range []string{"one.test", "two.test"} {
		if !slices.Contains(n.MatchDomains, domain) {
			t.Fatalf("DNS settings lack %s: %v", domain, n.MatchDomains)
		}
	}
	if !slices.Equal(n.DNSServers, []string{"100.100.100.100", "fd7a:115c:a1e0::53"}) {
		t.Fatalf("DNS servers %v", n.DNSServers)
	}

	// To the first network, at the address both networks use.
	payload := []byte("one device, two networks")
	got := d.reach(peerOne, udpPacket(inOne, peerOneAt, 41000, 41001, payload, false), 41001)
	checkPacket(t, "to network one", got, inOne, peerOneAt)
	nothingFor(t, "network two's device", peerTwo.tun.incoming, 41001)
	// To the second network, under its stand-in: there it comes from this
	// device's address in that network, to the device's own address.
	got = d.reach(peerTwo, udpPacket(inOne, shownTwo, 42000, 42001, payload, false), 42001)
	checkPacket(t, "to network two", got, inTwo, peerTwoAt)
	nothingFor(t, "network one's device", peerOne.tun.incoming, 42001)
	// And back: the system sees the stand-in talk to its one address.
	got = d.hear(peerTwo, udpPacket(peerTwoAt, inTwo, 42001, 42000, payload, false), 42000)
	checkPacket(t, "from network two", got, shownTwo, inOne)
	got = d.hear(peerOne, udpPacket(peerOneAt, inOne, 41001, 41000, payload, false), 41000)
	checkPacket(t, "from network one", got, peerOneAt, inOne)

	// The same over IPv6.
	peerTwo6 := peerTwo.backend.Status().TailscaleIPs[1]
	inTwo6 := d.engineOf(two).backend.Status().TailscaleIPs[1]
	shownTwo6, _, _ := newAliases(2).use(peerTwo6)
	got = d.reach(peerTwo, udpPacket(local6, shownTwo6, 43000, 43001, payload, false), 43001)
	checkPacket(t, "to network two over IPv6", got, inTwo6, peerTwo6)
	got = d.hear(peerTwo, udpPacket(peerTwo6, inTwo6, 43001, 43000, payload, false), 43000)
	checkPacket(t, "from network two over IPv6", got, shownTwo6, local6)

	// Each network's name service answers for its own names, with the
	// addresses this device uses. (It answers with IPv4 addresses only, for
	// devices that have one; lanes_test.go covers IPv6 answers.)
	for _, c := range []struct {
		name string
		kind dnsmessage.Type
		want netip.Addr
	}{
		{"peer-one.one.test.", dnsmessage.TypeA, peerOneAt},
		{"peer-two.two.test.", dnsmessage.TypeA, shownTwo},
		{"filler.two.test.", dnsmessage.TypeA, shownFiller},
		{"device.two.test.", dnsmessage.TypeA, inOne},
		{"device.one.test.", dnsmessage.TypeA, inOne},
	} {
		port := uint16(53100 + len(c.name) + int(c.kind))
		if got := d.lookup(inOne, port, c.name, c.kind); len(got) != 1 || got[0] != c.want {
			t.Fatalf("%s (%v) resolved to %v, want %s", c.name, c.kind, got, c.want)
		}
	}
	// The same lookup over IPv6 reaches the right network too.
	if got := d.lookup(local6, 53999, "peer-two.two.test.", dnsmessage.TypeA); len(got) != 1 || got[0] != shownTwo {
		t.Fatalf("peer-two.two.test over IPv6 resolved to %v", got)
	}
}

func TestOneNetworkInATunnelIsWhatAnEngineAloneIs(t *testing.T) {
	isolated(t)
	one := newTestNetwork(t, "one.test")
	peer, peerAt := one.peer(t, "peer")
	state := &savedState{}
	d := newDevice(t, state, one.config("device")).start()
	status := d.await("the network running", func(s tunnelStatus) bool {
		return len(s.Connections) == 1 && s.Connections[0].BackendState == "Running" && len(s.Connections[0].Peers) == 1
	})
	e := d.engineOf(one)
	alone := e.buildStatus(e.backend)
	whole, _ := json.Marshal(status.engineStatus)
	// What the engine reports is what the app gets, around the connection.
	alone.Error, status.engineStatus.Error = "", ""
	want, _ := json.Marshal(alone)
	whole, _ = json.Marshal(status.engineStatus)
	if string(whole) != string(want) {
		t.Fatalf("the tunnel's status differs from its only network's:\n%s\n%s", whole, want)
	}
	if c := status.Connections[0]; c.ControlURL != one.url || c.StandIns || c.Peers[0].IPs[0] != peerAt.String() || len(c.Peers[0].NetworkIPs) != 0 {
		t.Fatalf("the connection: %+v", c)
	}
	if len(status.Networks) != 1 || status.Networks[0].ControlURL != one.url {
		t.Fatalf("known networks: %+v", status.Networks)
	}
	inOne := netip.MustParseAddr(status.IPs[0])
	n := d.applied("the network's own settings", func(n networkSettings) bool { return len(n.Addresses) == 2 && len(n.DNSServers) == 2 })
	if !slices.Equal(n.Addresses, []string{status.IPs[0] + "/32", status.IPs[1] + "/128"}) {
		t.Fatalf("tunnel addresses %v, status %v", n.Addresses, status.IPs)
	}
	for _, route := range n.Routes {
		if block, ok := standInBlock(netip.MustParsePrefix(route).Addr()); ok {
			t.Fatalf("one network alone has a route to stand-ins of block %d", block)
		}
	}
	payload := []byte("one network")
	sent := udpPacket(inOne, peerAt, 44000, 44001, payload, true)
	if got := d.reach(peer, sent, 44001); string(got) != string(sent) {
		t.Fatal("a packet to the network was changed on the way")
	}
	back := udpPacket(peerAt, inOne, 44001, 44000, payload, true)
	if got := d.hear(peer, back, 44000); string(got) != string(back) {
		t.Fatal("a packet from the network was changed on the way")
	}

	// Its sign-in is kept in the network's own place, with the coordinator's
	// address and, once connected, its key.
	deadline := time.Now().Add(20 * time.Second)
	for {
		saved := d.tun.savedNetworks()
		if len(saved) == 1 {
			for place, network := range saved {
				if network.URL != one.url || network.Block != 1 {
					t.Fatalf("saved network: %+v", network)
				}
				names := d.tun.store.names(func(name string) bool { return strings.HasPrefix(name, placePrefix+place+"/") })
				if earlier := d.tun.earlierNames(); len(names) == 0 || len(earlier) != 0 {
					t.Fatalf("state names: %d in the network's place, %v outside", len(names), earlier)
				}
				if network.Key != "" {
					return
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("the network's place never had its coordinator's key: %+v", saved)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// A device that signed in before networks had their own places keeps every
// sign-in: nobody signs in again, an older app still finds what it saved,
// and each network's sign-in then lives on its own.
func TestSignInsFromBeforeSeveralNetworksAreKept(t *testing.T) {
	isolated(t)
	relay := integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	home, homeURL := signInControl(t, relay)
	work, workURL := signInControl(t, relay)
	state := &savedState{}

	// As the app did before: one network at a time, switching between them.
	e := connect(t, state, homeURL)
	signIn(t, e, home, homeURL)
	waitRecorded(t, state)
	homeKey := e.backend.Status().Self.PublicKey
	e.stop()
	e = connect(t, state, workURL)
	signIn(t, e, work, workURL)
	workKey := e.backend.Status().Self.PublicKey
	e.stop()
	before := map[string][]byte{}
	if err := json.Unmarshal(state.raw, &before); err != nil {
		t.Fatal(err)
	}

	// Now both at once, home first although work was used last.
	networks := []*testNetwork{{control: home, url: homeURL}, {control: work, url: workURL}}
	d := newDevice(t, state, networkConfig{ControlURL: homeURL, Hostname: "covee-switch-test"}, networkConfig{ControlURL: workURL, Hostname: "covee-switch-test"}).start()
	running := func(d *device) {
		t.Helper()
		d.await("both networks running without a sign-in", func(s tunnelStatus) bool {
			for _, c := range s.Connections {
				if c.BackendState == "NeedsLogin" {
					t.Fatalf("%s asks to sign in again", c.ControlURL)
				}
			}
			return len(s.Connections) == 2 && s.Connections[0].BackendState == "Running" && s.Connections[1].BackendState == "Running"
		})
		if got := d.engineOf(networks[0]).backend.Status().Self.PublicKey; got != homeKey {
			t.Fatal("this device joined the home network as another device")
		}
		if got := d.engineOf(networks[1]).backend.Status().Self.PublicKey; got != workKey {
			t.Fatal("this device joined the work network as another device")
		}
	}
	running(d)
	if nodes := len(home.AllNodes()) + len(work.AllNodes()); nodes != 2 {
		t.Fatalf("the coordinators know %d devices, want one each", nodes)
	}
	d.tun.stop()

	// What was saved before is still there, untouched, for an older app.
	after := map[string][]byte{}
	state.mu.Lock()
	err := json.Unmarshal(state.raw, &after)
	state.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range before {
		if string(after[name]) != string(value) {
			t.Fatalf("the entry %q saved before several networks was changed", name)
		}
	}
	places := 0
	for name := range after {
		if strings.HasPrefix(name, placePrefix) {
			places++
		}
	}
	if _, ok := after[string(networksState)]; !ok || places == 0 {
		t.Fatalf("no place was made for the networks: %d entries", places)
	}

	// Again, from each network's own place.
	again := newDevice(t, state, networkConfig{ControlURL: homeURL, Hostname: "covee-switch-test"}, networkConfig{ControlURL: workURL, Hostname: "covee-switch-test"}).start()
	running(again)
	again.tun.stop()

	// And an older app, with the address it used last.
	e = connect(t, state, workURL)
	defer e.stop()
	waitStatus(t, e, "an older app back on its network without signing in", func(st *ipnstate.Status) bool {
		if st.BackendState == "NeedsLogin" {
			t.Fatal("an older app has to sign in again")
		}
		return st.BackendState == "Running"
	})
}

func TestNetworksAreAddedAndRemovedWhileTheTunnelRuns(t *testing.T) {
	isolated(t)
	one, two := newTestNetwork(t, "one.test"), newTestNetwork(t, "two.test")
	peerOne, peerOneAt := one.peer(t, "peer-one")
	peerTwo, peerTwoAt := two.peer(t, "peer-two")
	two.peer(t, "filler")
	d := newDevice(t, &savedState{}, one.config("device")).start()
	status := d.await("network one running", func(s tunnelStatus) bool {
		return len(s.Connections) == 1 && s.Connections[0].BackendState == "Running" && len(s.Connections[0].Peers) == 1
	})
	inOne := netip.MustParseAddr(status.IPs[0])
	payload := []byte("added and removed")
	d.reach(peerOne, udpPacket(inOne, peerOneAt, 45000, 45001, payload, false), 45001)

	request := func(n *testNetwork) []byte {
		raw, _ := json.Marshal(n.config("device"))
		return raw
	}
	if err := d.tun.connect(request(two)); err != nil {
		t.Fatal(err)
	}
	if err := d.tun.connect(request(two)); !errors.Is(err, errAlreadyConnected) {
		t.Fatalf("connecting to the same network twice: %v", err)
	}
	for _, bad := range []string{`{}`, `not json`, `{"controlURL":"http://controller.example","hostname":"x"}`, `{"controlURL":"` + one.url + `","hostname":"x","extra":1}`} {
		if err := d.tun.connect([]byte(bad)); err == nil {
			t.Fatalf("the request %s was accepted", bad)
		}
	}
	shownTwo := netip.MustParseAddr("100.114.0.1")
	status = d.await("network two running beside network one", func(s tunnelStatus) bool {
		return len(s.Connections) == 2 && s.Connections[1].BackendState == "Running" && s.Connections[1].StandIns && len(s.Connections[1].Peers) == 2
	})
	inTwo := netip.MustParseAddr(d.connection(status, two).IPs[0])
	d.applied("routes to the stand-ins", func(n networkSettings) bool { return slices.Contains(n.Routes, "100.114.0.0/16") })
	got := d.reach(peerTwo, udpPacket(inOne, shownTwo, 46000, 46001, payload, false), 46001)
	checkPacket(t, "to the added network", got, inTwo, peerTwoAt)
	got = d.reach(peerOne, udpPacket(inOne, peerOneAt, 45000, 45002, payload, false), 45002)
	checkPacket(t, "to the first network, beside the added one", got, inOne, peerOneAt)

	// Leaving the first network changes nothing for the second: the system
	// keeps its address, and the devices keep their stand-ins.
	if err := d.tun.disconnect([]byte(`{"controlURL":"` + one.url + `"}`)); err != nil {
		t.Fatal(err)
	}
	if err := d.tun.disconnect([]byte(`{"controlURL":"` + one.url + `"}`)); !errors.Is(err, errNotConnected) {
		t.Fatalf("leaving a network twice: %v", err)
	}
	status = d.await("only network two connected", func(s tunnelStatus) bool {
		return len(s.Connections) == 1 && s.Connections[0].ControlURL == two.url && s.Connections[0].BackendState == "Running"
	})
	if !status.Connections[0].StandIns || status.BackendState != "Running" {
		t.Fatalf("after leaving network one: %+v", status.Connections[0])
	}
	n := d.applied("network one's routes gone", func(n networkSettings) bool {
		return !slices.Contains(n.MatchDomains, "one.test") && slices.Contains(n.MatchDomains, "two.test")
	})
	if len(n.Addresses) != 2 || n.Addresses[0] != inOne.String()+"/32" || !slices.Contains(n.Routes, "100.114.0.0/16") {
		t.Fatalf("after leaving network one the system has addresses %v and routes %v", n.Addresses, n.Routes)
	}
	got = d.reach(peerTwo, udpPacket(inOne, shownTwo, 46000, 46002, payload, false), 46002)
	checkPacket(t, "to network two after leaving network one", got, inTwo, peerTwoAt)
	got = d.hear(peerTwo, udpPacket(peerTwoAt, inTwo, 46002, 46000, payload, false), 46000)
	checkPacket(t, "from network two after leaving network one", got, shownTwo, inOne)
	if err := d.tun.submit(udpPacket(inOne, peerOneAt, 45000, 45003, payload, false)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	nothingFor(t, "the network this device left", peerOne.tun.incoming, 45003)

	// Back again: the first network is now the later one, and its device,
	// whose address the second network's device has, gets the stand-in.
	if err := d.tun.connect(request(one)); err != nil {
		t.Fatal(err)
	}
	status = d.await("network one connected again", func(s tunnelStatus) bool {
		return len(s.Connections) == 2 && s.Connections[1].ControlURL == one.url && s.Connections[1].BackendState == "Running" && len(s.Connections[1].Peers) == 1
	})
	if got := d.connection(status, one).IPs[0]; got != inOne.String() {
		t.Fatalf("this device came back to network one as %s, was %s", got, inOne)
	}

	// The number of networks at once has a limit.
	d.tun.mu.Lock()
	for len(d.tun.members) < maxNetworks {
		d.tun.members = append(d.tun.members, &member{cfg: engineConfig{ControlURL: fmt.Sprintf("https://n%d.example.com", len(d.tun.members))}})
	}
	d.tun.mu.Unlock()
	if err := d.tun.connect([]byte(`{"controlURL":"https://one-too-many.example.com","hostname":"device"}`)); !errors.Is(err, errTooManyNetworks) {
		t.Fatalf("connecting to one network too many: %v", err)
	}
}

// A network whose coordinator cannot be asked who it is does not keep the
// others from connecting, and connects when the coordinator is back.
func TestANetworkThatCannotStartTriesAgain(t *testing.T) {
	isolated(t)
	old := retryAfter
	retryAfter = 300 * time.Millisecond
	t.Cleanup(func() { retryAfter = old })
	one := newTestNetwork(t, "one.test")
	state := &savedState{}
	d := newDevice(t, state, one.config("device")).start()
	d.await("network one running", func(s tunnelStatus) bool { return s.BackendState == "Running" })
	d.tun.stop()

	// A second network at an address nothing listens on yet.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	away := &testNetwork{url: "http://" + address}
	d = newDevice(t, state, one.config("device"), away.config("device")).start()
	status := d.await("network one running, the other waiting", func(s tunnelStatus) bool {
		return len(s.Connections) == 2 && s.Connections[0].BackendState == "Running" && s.Connections[1].BackendState == "Stopped" && s.Connections[1].Error != ""
	})
	if status.BackendState != "Running" || !strings.Contains(status.Connections[1].Error, "could not reach "+away.url) {
		t.Fatalf("whole tunnel %s; the waiting network says %q", status.BackendState, status.Connections[1].Error)
	}

	relay := integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	control := &testcontrol.Server{DERPMap: relay, DNSConfig: &tailcfg.DNSConfig{Proxied: true}, MagicDNSDomain: "away.test", Logf: logger.Discard}
	control.HTTPTestServer = httptest.NewUnstartedServer(onlyControl(control))
	if control.HTTPTestServer.Listener, err = net.Listen("tcp", address); err != nil {
		t.Skipf("the address %s was taken meanwhile: %v", address, err)
	}
	control.HTTPTestServer.Start()
	t.Cleanup(control.HTTPTestServer.Close)
	d.await("the other network running too", func(s tunnelStatus) bool {
		return len(s.Connections) == 2 && s.Connections[1].BackendState == "Running" && s.Connections[1].Error == ""
	})

	// When no network can start, the tunnel does not start.
	listener, err = net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	nowhere := "http://" + listener.Addr().String()
	listener.Close()
	d.tun.stop()
	failing := newDevice(t, state, networkConfig{ControlURL: nowhere, Hostname: "device"})
	if err := failing.tun.start(); err == nil || !strings.Contains(err.Error(), "could not reach "+nowhere) {
		t.Fatalf("a tunnel whose only network cannot start: %v", err)
	}
}

// The device's internet traffic has one way out: choosing an exit node in
// one network ends the use of another network's.
func TestOneExitNodeForAllNetworks(t *testing.T) {
	isolated(t)
	one, two := newTestNetwork(t, "one.test"), newTestNetwork(t, "two.test")
	exitOne, _ := one.peer(t, "exit-one")
	exitTwo, _ := two.peer(t, "exit-two")
	exits := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
	one.control.SetSubnetRoutes(exitOne.backend.Status().Self.PublicKey, exits)
	two.control.SetSubnetRoutes(exitTwo.backend.Status().Self.PublicKey, exits)
	d := newDevice(t, &savedState{}, one.config("device"), two.config("device")).start()
	offered := func(c connectionStatus) string {
		for _, peer := range c.Peers {
			if peer.ExitNodeOption {
				return peer.ID
			}
		}
		return ""
	}
	status := d.await("both networks offering an exit node", func(s tunnelStatus) bool {
		return len(s.Connections) == 2 && offered(s.Connections[0]) != "" && offered(s.Connections[1]) != ""
	})
	idOne, idTwo := offered(status.Connections[0]), offered(status.Connections[1])
	choose := func(n *testNetwork, id string) error {
		raw, _ := json.Marshal(map[string]any{"network": n.url, "id": id, "allowLAN": false})
		return d.tun.setExitNode(raw)
	}
	if err := d.tun.setExitNode([]byte(`{"id":"` + idOne + `","allowLAN":false}`)); !errors.Is(err, errWhichNetwork) {
		t.Fatalf("a request that names no network: %v", err)
	}
	if err := d.tun.setExitNode([]byte(`{"network":"https://elsewhere.example.com","id":"` + idOne + `","allowLAN":false}`)); !errors.Is(err, errNotConnected) {
		t.Fatalf("a request for a network this device is not on: %v", err)
	}
	if err := choose(one, idOne); err != nil {
		t.Fatal(err)
	}
	d.await("network one's exit node in use", func(s tunnelStatus) bool {
		return len(s.Connections) == 2 && s.Connections[0].ExitNodeID == idOne && s.ExitNodeID == idOne
	})
	n := d.applied("all traffic and all DNS through the tunnel", func(n networkSettings) bool {
		return slices.Contains(n.Routes, "0.0.0.0/0") && len(n.MatchDomains) == 0 && len(n.DNSServers) > 0
	})
	if len(n.Addresses) != 2 {
		t.Fatalf("tunnel addresses %v", n.Addresses)
	}
	if err := choose(two, idTwo); err != nil {
		t.Fatal(err)
	}
	d.await("network two's exit node in place of network one's", func(s tunnelStatus) bool {
		return len(s.Connections) == 2 && s.Connections[0].ExitNodeID == "" && s.Connections[1].ExitNodeID == idTwo && s.ExitNodeID == idTwo
	})
	if using, _ := d.engineOf(one).exitNode(); using != "" {
		t.Fatalf("network one still uses the exit node %s", using)
	}
	if err := choose(two, ""); err != nil {
		t.Fatal(err)
	}
	d.applied("no exit node", func(n networkSettings) bool {
		return !slices.Contains(n.Routes, "0.0.0.0/0") && len(n.MatchDomains) > 0
	})

	// Turning a network's routes off and on names the network too.
	if err := d.tun.setAcceptRoutes([]byte(`{"network":"` + two.url + `","accept":false}`)); err != nil {
		t.Fatal(err)
	}
	d.await("network two's routes off", func(s tunnelStatus) bool {
		return len(s.Connections) == 2 && s.Connections[0].AcceptRoutes && !s.Connections[1].AcceptRoutes && !s.AcceptRoutes
	})
	if canOfferExitNode {
		if err := choose(one, idOne); err != nil {
			t.Fatal(err)
		}
		if err := d.tun.setOfferExitNode([]byte(`{"network":"` + two.url + `","offer":true}`)); !errors.Is(err, errUsingExit) {
			t.Fatalf("offering this device as an exit node while it uses another network's: %v", err)
		}
		if err := choose(one, ""); err != nil {
			t.Fatal(err)
		}
		if err := d.tun.setOfferExitNode([]byte(`{"network":"` + two.url + `","offer":true}`)); err != nil {
			t.Fatal(err)
		}
		if err := choose(one, idOne); !errors.Is(err, errOfferingExit) {
			t.Fatalf("using an exit node while this device is one for another network: %v", err)
		}
	}
}

func TestTunnelConfig(t *testing.T) {
	good := `{"networks":[{"controlURL":"https://one.example.com","hostname":"mac"},{"controlURL":"https://two.example.com","hostname":"mac","acceptRoutes":true,"authKey":"k"}],"requireNetworkAck":true,"tunnelInterfaceName":"utun7"}`
	if !carriesNetworks([]byte(good)) || carriesNetworks([]byte(`{"controlURL":"https://one.example.com","hostname":"mac"}`)) || carriesNetworks([]byte(`[]`)) {
		t.Fatal("configs are not told apart by their networks list")
	}
	cfg, err := parseTunnelConfig([]byte(good))
	if err != nil || len(cfg.Networks) != 2 || !cfg.RequireNetworkAck || !cfg.Networks[1].AcceptRoutes {
		t.Fatalf("a good config: %+v, %v", cfg, err)
	}
	if got := cfg.engineConfig(cfg.Networks[1]); got.TunnelInterfaceName != "utun7" || got.AuthKey != "k" || got.ControlURL != "https://two.example.com" {
		t.Fatalf("a network's engine config: %+v", got)
	}
	many := make([]string, maxNetworks+1)
	for i := range many {
		many[i] = fmt.Sprintf(`{"controlURL":"https://n%d.example.com","hostname":"mac"}`, i)
	}
	for what, bad := range map[string]string{
		"no network":              `{"networks":[]}`,
		"an unsafe controller":    `{"networks":[{"controlURL":"http://one.example.com","hostname":"mac"}]}`,
		"a missing hostname":      `{"networks":[{"controlURL":"https://one.example.com"}]}`,
		"a controller twice":      `{"networks":[{"controlURL":"https://one.example.com","hostname":"a"},{"controlURL":"https://ONE.example.com/","hostname":"b"}]}`,
		"an unknown field":        `{"networks":[{"controlURL":"https://one.example.com","hostname":"mac","requireNetworkAck":true}]}`,
		"one network's fields":    `{"networks":[{"controlURL":"https://one.example.com","hostname":"mac"}],"controlURL":"https://two.example.com"}`,
		"a bad interface name":    `{"networks":[{"controlURL":"https://one.example.com","hostname":"mac"}],"tunnelInterfaceName":"utun 7"}`,
		"too many networks":       `{"networks":[` + strings.Join(many, ",") + `]}`,
		"two objects":             good + good,
		"something else":          `{"networks":7}`,
		"a network not an object": `{"networks":["https://one.example.com"]}`,
	} {
		if _, err := parseTunnelConfig([]byte(bad)); err == nil {
			t.Fatalf("a config with %s was accepted", what)
		}
	}
}

// A tunnel ends, as an engine alone does, when the platform cannot save a
// network's identity: the app gets that one event, and nothing more passes.
func TestATunnelStopsWhenASignInCannotBeSaved(t *testing.T) {
	isolated(t)
	one := newTestNetwork(t, "one.test")
	rejected := false
	var mu sync.Mutex
	store, err := newKeychainStore([]byte(`{}`), func(raw []byte) error {
		var next map[string][]byte
		if err := json.Unmarshal(raw, &next); err != nil {
			return err
		}
		mu.Lock()
		defer mu.Unlock()
		for name, value := range next {
			var prefs ipn.Prefs
			if strings.Contains(name, "/profile-") && json.Unmarshal(value, &prefs) == nil && prefs.Persist != nil && prefs.Persist.NodeID != "" {
				rejected = true
				return errors.New("the keychain is locked")
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	tun := newTunnel(tunnelConfig{Networks: []networkConfig{one.config("device")}}, store)
	t.Cleanup(tun.stop)
	go tun.start()
	deadline := time.Now().Add(30 * time.Second)
	for {
		raw, code := tun.nextEvent(maxEventBytes + 1)
		if code > 0 && string(raw) == string(persistenceEvent) {
			break
		}
		if code == codeClosed || time.Now().After(deadline) {
			t.Fatalf("the failure never reached the app (last read %d)", code)
		}
	}
	mu.Lock()
	if !rejected {
		t.Fatal("the failure was reported before the device's identity was refused")
	}
	mu.Unlock()
	if !tun.fatal.Load() || tun.problem() != persistenceFailure {
		t.Fatalf("the tunnel's problem is %q", tun.problem())
	}
	if _, code := tun.nextEvent(maxEventBytes + 1); code != codeClosed {
		t.Fatalf("events after the failure: %d", code)
	}
	if _, code := tun.readPacket(maxPacketBytes); code != codeClosed {
		t.Fatalf("packets after the failure: %d", code)
	}
	select {
	case <-tun.done:
	case <-time.After(20 * time.Second):
		t.Fatal("the tunnel did not stop")
	}
}

// reportingTunnel is a tunnel whose networks have engines that never start:
// the test reports each network's settings itself, in the order it wants.
func reportingTunnel(t *testing.T, addresses ...string) (*tunnel, func() networkSettings) {
	t.Helper()
	store, err := newKeychainStore([]byte(`{}`), func([]byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	cfg := tunnelConfig{}
	for _, address := range addresses {
		cfg.Networks = append(cfg.Networks, networkConfig{ControlURL: address, Hostname: "device"})
	}
	tun := newTunnel(cfg, store)
	tun.born = time.Now()
	for i, m := range tun.members {
		m.e, m.alias = newEngineIn(m.cfg, nil), newAliases(byte(i+1))
	}
	last := func() networkSettings {
		t.Helper()
		var event struct {
			Network networkSettings `json:"network"`
		}
		for {
			select {
			case raw := <-tun.settings:
				event.Network = networkSettings{}
				if err := json.Unmarshal(raw, &event); err != nil {
					t.Fatal(err)
				}
			default:
				return event.Network
			}
		}
	}
	return tun, last
}

func report(t *testing.T, tun *tunnel, m *member, n networkSettings) {
	t.Helper()
	if n.MTU == 0 {
		n.MTU = 1280
	}
	if err := tun.networkChanged(m, m.e, n); err != nil {
		t.Fatal(err)
	}
}

func TestTheSystemsSettingsForSeveralNetworks(t *testing.T) {
	tun, last := reportingTunnel(t, "https://one.example.com", "https://two.example.com")
	one, two := tun.members[0], tun.members[1]
	inOne := networkSettings{
		Addresses: []string{"100.64.0.2/32", "fd7a:115c:a1e0::2/128"}, Routes: []string{"100.64.0.1/32", "100.100.100.100/32", "192.168.1.0/24"},
		ExcludedRoutes: []string{}, DNSServers: []string{"100.100.100.100"}, MatchDomains: []string{"one.example.com", "64.100.in-addr.arpa"}, SearchDomains: []string{"one.example.com"},
	}
	inTwo := networkSettings{
		Addresses: []string{"100.71.16.9/32", "fd7a:115c:a1e0:77::9/128"}, Routes: []string{"100.71.16.0/20", "100.100.100.100/32", "192.168.1.0/24"},
		ExcludedRoutes: []string{"192.168.1.1/32"}, DNSServers: []string{"100.100.100.100"}, MatchDomains: []string{"Two.Example.com"}, SearchDomains: []string{"two.example.com"}, MTU: 1200,
	}

	// The second network reports first: until the first does, the system
	// has the second's address.
	report(t, tun, two, inTwo)
	if n := last(); !slices.Equal(n.Addresses, inTwo.Addresses) || n.MTU != 1200 {
		t.Fatalf("with only the second network: %+v", n)
	}
	report(t, tun, one, inOne)
	n := last()
	if !slices.Equal(n.Addresses, inOne.Addresses) {
		t.Fatalf("the system's addresses are %v, want the first listed network's %v", n.Addresses, inOne.Addresses)
	}
	if !slices.Equal(n.Routes, []string{"100.64.0.1/32", "100.100.100.100/32", "192.168.1.0/24", "100.71.16.0/20"}) {
		t.Fatalf("routes %v", n.Routes)
	}
	if !slices.Equal(n.ExcludedRoutes, inTwo.ExcludedRoutes) || !slices.Equal(n.DNSServers, []string{"100.100.100.100"}) || n.MTU != 1200 {
		t.Fatalf("merged settings %+v", n)
	}
	if !slices.Equal(n.MatchDomains, []string{"one.example.com", "64.100.in-addr.arpa", "Two.Example.com"}) || !slices.Equal(n.SearchDomains, []string{"one.example.com", "two.example.com"}) {
		t.Fatalf("names: match %v, search %v", n.MatchDomains, n.SearchDomains)
	}
	generation := n.Generation

	// The same settings again change nothing for the system.
	report(t, tun, two, inTwo)
	if n := last(); n.Generation != 0 {
		t.Fatalf("unchanged settings were sent again: %+v", n)
	}
	// A device that needs a stand-in brings the route to the stand-ins.
	two.alias.use(netip.MustParseAddr("100.71.16.1"))
	if err := tun.apply(nil); err != nil {
		t.Fatal(err)
	}
	if n = last(); n.Generation != generation+1 || !slices.Contains(n.Routes, "100.114.0.0/16") || !slices.Contains(n.Routes, "fd7a:115c:a1e2::/48") || slices.Contains(n.Routes, "100.113.0.0/16") {
		t.Fatalf("routes with a stand-in in use: %+v", n)
	}
	// A network that takes all DNS (an exit node, or a coordinator that
	// overrides local DNS) makes the system send every lookup.
	all := inTwo
	all.MatchDomains = []string{}
	report(t, tun, two, all)
	if n = last(); len(n.MatchDomains) != 0 || len(n.DNSServers) != 1 {
		t.Fatalf("with a network that takes all DNS: match %v, servers %v", n.MatchDomains, n.DNSServers)
	}
	report(t, tun, two, inTwo)

	// The first network signs out: the system keeps its address, so the
	// second network's connections live on.
	report(t, tun, one, networkSettings{Addresses: []string{}, Routes: []string{}, ExcludedRoutes: []string{}, DNSServers: []string{}, MatchDomains: []string{}, SearchDomains: []string{}})
	if n = last(); !slices.Equal(n.Addresses, inOne.Addresses) || slices.Contains(n.Routes, "100.64.0.1/32") || !slices.Contains(n.Routes, "100.71.16.0/20") {
		t.Fatalf("after the first network signed out: %+v", n)
	}
	// And when it is back, with the same address or another, nothing moves.
	moved := inOne
	moved.Addresses = []string{"100.64.0.5/32", "fd7a:115c:a1e0::5/128"}
	report(t, tun, one, moved)
	if n = last(); !slices.Equal(n.Addresses, inOne.Addresses) {
		t.Fatalf("the system's addresses moved to %v", n.Addresses)
	}
	if v := tun.view.Load(); v.plain || v.local[0].String() != "100.64.0.2" || v.lanes[0].own[0].String() != "100.64.0.5" {
		t.Fatalf("the packet path: local %v", v.local)
	}

	// Past the start, a later report does not move the system's address.
	old := startWindow
	startWindow = 0
	t.Cleanup(func() { startWindow = old })
	tun, last = reportingTunnel(t, "https://one.example.com", "https://two.example.com")
	report(t, tun, tun.members[1], inTwo)
	report(t, tun, tun.members[0], inOne)
	if n = last(); !slices.Equal(n.Addresses, inTwo.Addresses) {
		t.Fatalf("long after the start the system's addresses moved to %v", n.Addresses)
	}
	startWindow = old
	// Nor does a network added while the tunnel runs.
	tun, last = reportingTunnel(t, "https://two.example.com")
	added := &member{cfg: engineConfig{ControlURL: "https://one.example.com", Hostname: "device"}, alias: newAliases(2)}
	added.e = newEngineIn(added.cfg, nil)
	tun.members = append([]*member{added}, tun.members...)
	report(t, tun, tun.members[1], inTwo)
	report(t, tun, added, inOne)
	if n = last(); !slices.Equal(n.Addresses, inTwo.Addresses) {
		t.Fatalf("a network added later took the system's addresses: %v", n.Addresses)
	}
}
