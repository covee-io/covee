package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tailscale.com/ipn"
)

// A tunnel connects one device to several networks at the same time. Apple
// gives an app one packet tunnel, so every network's packets pass through
// the one tunnel interface; the tunnel runs an engine for each network
// behind it and is to the app what one engine is: one stream of events, one
// set of system settings, one packet queue each way.
//
// lanes.go has the packet path, places.go where each network's sign-in is
// kept. This file has the rest: the networks' lives, the system settings all
// of them need, and the status the app shows.

// networkConfig is what a tunnel's config says about one network.
type networkConfig struct {
	ControlURL   string `json:"controlURL"`
	Hostname     string `json:"hostname"`
	AuthKey      string `json:"authKey,omitempty"`
	AcceptRoutes bool   `json:"acceptRoutes"`
	CAPEM        string `json:"caPEM,omitempty"`
}

type tunnelConfig struct {
	Networks            []networkConfig `json:"networks"`
	RequireNetworkAck   bool            `json:"requireNetworkAck"`
	TunnelInterfaceName string          `json:"tunnelInterfaceName,omitempty"`
}

func (cfg tunnelConfig) engineConfig(n networkConfig) engineConfig {
	return engineConfig{ControlURL: n.ControlURL, Hostname: n.Hostname, AuthKey: n.AuthKey, AcceptRoutes: n.AcceptRoutes,
		CAPEM: n.CAPEM, TunnelInterfaceName: cfg.TunnelInterfaceName}
}

var (
	errTooManyNetworks = fmt.Errorf("This device connects to at most %d networks at the same time. Disconnect from one first.", maxNetworks)
	errNotConnected    = errors.New("This device is not connected to that network.")
	errWhichNetwork    = errors.New("the request must name the network it is for")
	errOneNetwork      = errors.New("this connection carries one network")
)

// carriesNetworks reports whether a config is a tunnel's: one that lists
// networks. Any other config is one engine's.
func carriesNetworks(raw []byte) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return false
	}
	_, ok := fields["networks"]
	return ok
}

func parseTunnelConfig(raw []byte) (tunnelConfig, error) {
	var cfg tunnelConfig
	if err := decodeConfig(raw, &cfg); err != nil {
		return cfg, err
	}
	if len(cfg.Networks) == 0 {
		return cfg, errors.New("networks must list at least one network")
	}
	if len(cfg.Networks) > maxNetworks {
		return cfg, errTooManyNetworks
	}
	for i, n := range cfg.Networks {
		if err := cfg.engineConfig(n).validateNetwork(); err != nil {
			return cfg, err
		}
		for _, earlier := range cfg.Networks[:i] {
			if sameControl(earlier.ControlURL, n.ControlURL) {
				return cfg, errors.New("networks lists a controller more than once")
			}
		}
	}
	return cfg, validateInterfaceName(cfg.TunnelInterfaceName)
}

// member is one of a tunnel's networks.
type member struct {
	cfg engineConfig
	// listed: the tunnel's config named the network, so it started with
	// the tunnel.
	listed bool
	// The rest is guarded by tunnel.mu.
	seen     [2]bool // it has had an address of the family in this tunnel
	e        *engine // nil while the network is not running
	starting bool
	place    string   // where its sign-in is kept (places.go)
	alias    *aliases // its stand-in addresses, once it has a place
	settings *networkSettings
	own      [2]netip.Addr // this device's addresses in the network
	domains  []string
	allDNS   bool
	status   *engineStatus
	problem  string
	retryAt  time.Time
}

func (m *member) reset() {
	m.e, m.place, m.alias, m.settings, m.status = nil, "", nil, nil, nil
	m.own, m.domains, m.allDNS = [2]netip.Addr{}, nil, false
}

// How long a network that could not start waits before it tries again.
var retryAfter = 30 * time.Second

// Networks that start with the tunnel report their addresses in any order.
// For this long after the start, the address of a network listed earlier
// takes the place of a later one's as the system's address, so that a
// device has the same addresses every time it connects. After that the
// system's address stays, and with it the connections that use it.
var startWindow = 10 * time.Second

type tunnel struct {
	outbox
	cfg   tunnelConfig
	store *keychainStore

	// mu guards the members and what they last reported. It is never held
	// across a call into an engine or a wait.
	mu      sync.Mutex
	members []*member
	// local is this device's address on the system's side, IPv4 and IPv6:
	// the address the first network gave (see startWindow). localOf is the
	// network it is from, or nil once that network left; the address then
	// stays, so that the other networks' connections live on.
	local   [2]netip.Addr
	localOf [2]*member
	view    atomic.Pointer[view]

	stateMu sync.Mutex // choosing where a network's sign-in is kept
	// applyMu lets one change of the system's settings through at a time.
	applyMu sync.Mutex
	applied *networkSettings // what the system has, under applyMu
	nextGen atomic.Uint64
	ackMu   sync.Mutex
	acks    map[uint64]chan error

	// Packets from every network to the system.
	packets    chan []byte
	flow       chan struct{} // closed when no more packets pass
	flowOnce   sync.Once
	packetMu   sync.Mutex
	packetHold []byte

	errMu     sync.Mutex
	lastError string
	failedAt  atomic.Pointer[time.Time] // when a sign-in could not be saved

	lifeMu   sync.Mutex
	started  bool
	born     time.Time // when start began, under mu
	running  atomic.Bool
	stopOnce sync.Once
	workers  sync.WaitGroup
	kick     chan struct{} // the system's settings need another look
}

func newTunnel(cfg tunnelConfig, store *keychainStore) *tunnel {
	t := &tunnel{
		outbox: newOutbox(), cfg: cfg, store: store, acks: make(map[uint64]chan error),
		packets: make(chan []byte, 256), flow: make(chan struct{}), kick: make(chan struct{}, 1),
	}
	for _, n := range cfg.Networks {
		t.members = append(t.members, &member{cfg: cfg.engineConfig(n), listed: true})
	}
	t.refresh()
	store.onFailure = t.failPersistence
	return t
}

func (t *tunnel) box() *outbox { return &t.outbox }

func (t *tunnel) closeFlow() { t.flowOnce.Do(func() { close(t.flow) }) }

// failPersistence ends the tunnel when the platform could not save a
// network's identity, as it ends an engine alone. WriteState callers may
// hold a backend's locks: close the packet path here and stop the engines
// from another goroutine.
func (t *tunnel) failPersistence() {
	t.deliveryMu.Lock()
	first := !t.fatal.Load()
	if first {
		now := time.Now()
		t.failedAt.Store(&now)
		t.closeFlow()
		t.fatal.Store(true)
		t.errMu.Lock()
		t.lastError = persistenceFailure
		t.errMu.Unlock()
	}
	t.deliveryMu.Unlock()
	if first {
		go t.stop()
	}
}

// start connects every network at once. It fails when none could start,
// with the first network's reason; a network that could not start while
// another did tries again later.
func (t *tunnel) start() error {
	t.lifeMu.Lock()
	defer t.lifeMu.Unlock()
	select {
	case <-t.done:
		return io.EOF
	default:
	}
	if t.started {
		return errors.New("engine already started")
	}
	t.started = true
	t.mu.Lock()
	t.born = time.Now()
	members := slices.Clone(t.members)
	t.mu.Unlock()
	failures := make([]error, len(members))
	var starting sync.WaitGroup
	for i, m := range members {
		starting.Add(1)
		go func() {
			defer starting.Done()
			failures[i] = t.launch(m)
		}()
	}
	starting.Wait()
	if t.fatal.Load() {
		return errors.New(persistenceFailure)
	}
	if !slices.Contains(failures, nil) {
		return failures[0]
	}
	t.running.Store(true)
	t.workers.Add(1)
	go t.tick()
	t.publish()
	return nil
}

// launch starts an engine for a network. A network that cannot start keeps
// its reason and tries again after retryAfter.
func (t *tunnel) launch(m *member) error {
	e := newEngineIn(m.cfg, nil)
	e.chooseState = func() (stateStore, error) { return t.stateFor(m, e) }
	e.onNetwork = func(n networkSettings) error { return t.networkChanged(m, e, n) }
	e.onStatus = func(status engineStatus) { t.statusChanged(m, e, status) }
	e.onProblem = func(message string) { t.problemOf(m, e, message) }
	e.tun.incoming = t.packets
	e.tun.toNative = func(p []byte) bool { return t.toNative(e, p) }

	t.mu.Lock()
	select {
	case <-t.done:
		t.mu.Unlock()
		return io.EOF
	default:
	}
	if m.e != nil || m.starting || !slices.Contains(t.members, m) {
		t.mu.Unlock()
		return errors.New("the network is already starting")
	}
	m.e, m.starting = e, true
	t.refresh()
	t.mu.Unlock()

	err := e.start()
	if err != nil {
		e.recordError(err)
		e.retire(t.done)
	}
	t.mu.Lock()
	m.starting = false
	if err != nil && m.e == e {
		m.reset()
		m.retryAt = time.Now().Add(retryAfter)
	} else if err == nil {
		m.problem = ""
	}
	t.refresh()
	t.mu.Unlock()
	if err != nil {
		t.wake()
	}
	return err
}

// tick is the tunnel's own ticker: it retries networks that could not
// start, brings the system's settings in line when asked, and keeps the
// status fresh when no engine does.
func (t *tunnel) tick() {
	defer t.workers.Done()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-t.done:
			return
		case <-t.kick:
			if err := t.apply(nil); err != nil {
				t.recordError(err)
			}
		case now := <-ticker.C:
			t.mu.Lock()
			var due []*member
			for _, m := range t.members {
				if m.e == nil && !m.starting && now.After(m.retryAt) {
					due = append(due, m)
				}
			}
			t.mu.Unlock()
			for _, m := range due {
				t.workers.Add(1)
				go func() {
					defer t.workers.Done()
					_ = t.launch(m)
				}()
			}
			t.rememberKeys()
			t.publish()
		}
	}
}

// wake asks the ticker to look at the system's settings again. It never
// waits, so the packet path may call it.
func (t *tunnel) wake() {
	select {
	case t.kick <- struct{}{}:
	default:
	}
}

func (t *tunnel) find(address string) *member {
	for _, m := range t.members {
		if sameControl(m.cfg.ControlURL, address) {
			return m
		}
	}
	return nil
}

// connect adds a network to a running tunnel: {controlURL, hostname,
// authKey?, acceptRoutes?, caPEM?}. It returns once the network's engine
// runs; a network that cannot start is not kept.
func (t *tunnel) connect(raw []byte) error {
	var n networkConfig
	if err := decodeConfig(raw, &n); err != nil {
		return errors.New("invalid network request")
	}
	cfg := t.cfg.engineConfig(n)
	if err := cfg.validateNetwork(); err != nil {
		return err
	}
	select {
	case <-t.done:
		return io.EOF
	default:
	}
	if !t.running.Load() {
		return errors.New("the networking engine is not running")
	}
	t.mu.Lock()
	if t.find(n.ControlURL) != nil {
		t.mu.Unlock()
		return errAlreadyConnected
	}
	if len(t.members) >= maxNetworks {
		t.mu.Unlock()
		return errTooManyNetworks
	}
	m := &member{cfg: cfg}
	t.members = append(t.members, m)
	t.mu.Unlock()
	if err := t.launch(m); err != nil {
		t.mu.Lock()
		t.members = slices.DeleteFunc(t.members, func(other *member) bool { return other == m })
		t.refresh()
		t.mu.Unlock()
		if errors.Is(err, io.EOF) || errors.Is(err, errAlreadyConnected) {
			return err
		}
		return errors.New(cfg.sanitized(err.Error()))
	}
	t.publish()
	return nil
}

// disconnect takes a network out of a running tunnel: {controlURL}. The
// other networks stay connected.
func (t *tunnel) disconnect(raw []byte) error {
	var request struct {
		ControlURL string `json:"controlURL"`
	}
	if err := decodeConfig(raw, &request); err != nil || request.ControlURL == "" {
		return errors.New("invalid network request")
	}
	select {
	case <-t.done:
		return io.EOF
	default:
	}
	t.mu.Lock()
	m := t.find(request.ControlURL)
	if m == nil {
		t.mu.Unlock()
		return errNotConnected
	}
	e := m.e
	m.reset()
	t.members = slices.DeleteFunc(t.members, func(other *member) bool { return other == m })
	t.refresh()
	t.mu.Unlock()
	// The system loses the network's routes and names first, then the
	// network's engine goes; the place its sign-in is kept in is free for a
	// new connection only once it is gone.
	if err := t.apply(nil); err != nil {
		t.recordError(err)
	}
	t.publish()
	if e != nil {
		e.retire(t.done)
	}
	return nil
}

// networkChanged takes the settings a network's engine wants from the
// system, and returns once the system has what all networks want.
func (t *tunnel) networkChanged(m *member, e *engine, n networkSettings) error {
	t.mu.Lock()
	if m.e != e {
		t.mu.Unlock()
		return nil
	}
	m.settings, m.own = &n, [2]netip.Addr{}
	for _, address := range n.Addresses {
		if prefix, err := netip.ParsePrefix(address); err == nil && !m.own[family(prefix.Addr())].IsValid() {
			m.own[family(prefix.Addr())] = prefix.Addr()
		}
	}
	for f := range m.own {
		if !m.own[f].IsValid() || m.seen[f] {
			continue
		}
		m.seen[f] = true
		from := t.localOf[f]
		if m.listed && from != nil && from != m && time.Since(t.born) < startWindow && slices.Index(t.members, m) < slices.Index(t.members, from) {
			t.localOf[f] = m
		}
	}
	m.domains = make([]string, 0, len(n.MatchDomains))
	for _, domain := range n.MatchDomains {
		m.domains = append(m.domains, strings.ToLower(domain))
	}
	m.allDNS = len(n.DNSServers) > 0 && len(n.MatchDomains) == 0
	t.refresh()
	t.mu.Unlock()
	return t.apply(e.done)
}

// refresh rebuilds the packet path's view from the members. Call with mu
// held.
func (t *tunnel) refresh() {
	v := &view{t: t}
	for _, m := range t.members {
		if m.e != nil {
			l := &lane{e: m.e, dev: m.e.tun, alias: m.alias, own: m.own, routes: m.e.routeTo, domains: m.domains, allDNS: m.allDNS}
			v.lanes = append(v.lanes, l)
			if m.alias != nil {
				v.byBlock[m.alias.block] = l
			}
		}
	}
	for f := range t.local {
		from := t.localOf[f]
		if from != nil && (!slices.Contains(t.members, from) || !from.own[f].IsValid()) {
			from = nil
		}
		if from == nil {
			var first *member
			for _, m := range t.members {
				if m.own[f].IsValid() {
					if first == nil {
						first = m
					}
					if m.own[f] == t.local[f] {
						first = m
						break
					}
				}
			}
			switch {
			case first == nil:
				t.local[f] = netip.Addr{}
			case !t.local[f].IsValid() || first.own[f] == t.local[f]:
				from = first
			}
		}
		if from != nil {
			t.local[f] = from.own[f]
		}
		t.localOf[f] = from
	}
	v.local = t.local
	v.plain = len(v.lanes) == 1 && v.lanes[0].own == v.local && (v.lanes[0].alias == nil || !v.lanes[0].alias.inUse())
	t.view.Store(v)
}

// merged is what the system needs for all networks together. Call with mu
// held. ok is false while no network has asked for anything.
func (t *tunnel) merged() (n networkSettings, ok bool) {
	var with []*member
	for _, m := range t.members {
		if m.e != nil && m.settings != nil {
			with = append(with, m)
		}
	}
	if len(with) == 1 && t.view.Load().plain {
		// One network alone: what it asked for, as it asked.
		n = *with[0].settings
		n.Generation = 0
		return n, true
	}
	n = networkSettings{Addresses: []string{}, Routes: []string{}, ExcludedRoutes: []string{}, DNSServers: []string{},
		MatchDomains: []string{}, SearchDomains: []string{}}
	add := func(list *[]string, values ...string) {
		for _, value := range values {
			if !slices.Contains(*list, value) {
				*list = append(*list, value)
			}
		}
	}
	for _, local := range t.local {
		if local.IsValid() {
			add(&n.Addresses, netip.PrefixFrom(local, local.BitLen()).String())
		}
	}
	allDNS := false
	for _, m := range with {
		s := m.settings
		add(&n.Routes, s.Routes...)
		if m.alias != nil && m.alias.inUse() {
			v4, v6 := m.alias.routes()
			add(&n.Routes, v4.String(), v6.String())
		}
		add(&n.ExcludedRoutes, s.ExcludedRoutes...)
		add(&n.DNSServers, s.DNSServers...)
		add(&n.MatchDomains, s.MatchDomains...)
		add(&n.SearchDomains, s.SearchDomains...)
		allDNS = allDNS || m.allDNS
		if n.MTU == 0 || (s.MTU > 0 && s.MTU < n.MTU) {
			n.MTU = s.MTU
		}
	}
	if allDNS {
		// One network takes every lookup, so the system sends them all.
		n.MatchDomains = []string{}
	}
	if n.MTU == 0 {
		n.MTU = 1280
	}
	return n, len(with) > 0
}

// apply gives the system the settings all networks need, when they differ
// from what it has, and waits for it to take them as an engine alone does.
// cancel ends the wait early.
func (t *tunnel) apply(cancel <-chan struct{}) error {
	t.applyMu.Lock()
	defer t.applyMu.Unlock()
	select {
	case <-t.done:
		return nil
	default:
	}
	t.mu.Lock()
	t.refresh()
	want, ok := t.merged()
	t.mu.Unlock()
	if (!ok && t.applied == nil) || (t.applied != nil && reflect.DeepEqual(*t.applied, want)) {
		return nil
	}
	sent := want
	sent.Generation = t.nextGen.Add(1)
	raw, err := json.Marshal(struct {
		Type    string          `json:"type"`
		Network networkSettings `json:"network"`
	}{"network", sent})
	if err != nil || len(raw) > maxEventBytes {
		return errors.New("network settings exceed event limit")
	}
	var ack chan error
	if t.cfg.RequireNetworkAck {
		ack = make(chan error, 1)
		t.ackMu.Lock()
		t.acks[sent.Generation] = ack
		t.ackMu.Unlock()
		defer func() { t.ackMu.Lock(); delete(t.acks, sent.Generation); t.ackMu.Unlock() }()
	}
	select {
	case <-t.done:
		return nil
	case t.settings <- raw:
	default:
		return errors.New("network settings consumer is not keeping up")
	}
	if ack == nil {
		t.applied = &want
		return nil
	}
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	select {
	case <-t.done:
		return nil
	case <-cancel:
		return nil
	case err := <-ack:
		if err == nil {
			t.applied = &want
		}
		return err
	case <-timer.C:
		return errors.New("native network settings acknowledgement timed out")
	}
}

func (t *tunnel) acknowledge(generation uint64, nativeError string) error {
	t.ackMu.Lock()
	ack := t.acks[generation]
	t.ackMu.Unlock()
	if ack == nil {
		return errors.New("network settings generation is no longer pending")
	}
	var err error
	if nativeError != "" {
		err = errors.New("native network settings failed: " + engineConfig{}.sanitized(nativeError))
	}
	select {
	case ack <- err:
		return nil
	default:
		return errors.New("network settings generation was already acknowledged")
	}
}

func (t *tunnel) statusChanged(m *member, e *engine, status engineStatus) {
	t.mu.Lock()
	if m.e == e {
		m.status = &status
	}
	t.mu.Unlock()
	t.publish()
}

// problemOf takes a problem a network's engine met. The app gets it as an
// event that names the network, and in the network's status.
func (t *tunnel) problemOf(m *member, e *engine, message string) {
	t.mu.Lock()
	if m.e == e || m.e == nil {
		m.problem = message
	}
	t.mu.Unlock()
	t.report(message, m.cfg.ControlURL)
}

func (t *tunnel) report(message, network string) {
	t.deliveryMu.RLock()
	defer t.deliveryMu.RUnlock()
	if t.fatal.Load() {
		return
	}
	t.errMu.Lock()
	t.lastError = message
	t.errMu.Unlock()
	raw, _ := json.Marshal(struct {
		Type    string `json:"type"`
		Error   string `json:"error"`
		Network string `json:"network,omitempty"`
	}{"error", message, network})
	select {
	case <-t.done:
	case t.errors <- raw:
	default:
	}
}

func (t *tunnel) recordError(err error) {
	if err != nil {
		t.report(engineConfig{}.sanitized(err.Error()), "")
	}
}

func (t *tunnel) problem() string {
	t.errMu.Lock()
	defer t.errMu.Unlock()
	return t.lastError
}

// connectionStatus is one network's status in a tunnel's.
type connectionStatus struct {
	ControlURL string `json:"controlURL"`
	engineStatus
	// StandIns: this device reaches some of the network's devices under
	// stand-in addresses, because a network connected before it uses the
	// same addresses. Each such peer has its own under networkIPs.
	StandIns bool `json:"standIns,omitempty"`
}

// tunnelStatus is the status of a tunnel: each network's under connections,
// and around them the status of the whole. With one network the whole is
// that network's status, as an engine alone reports it. With several:
// backendState is Running when any network runs, else NeedsLogin when one
// waits for a sign-in; authURL is the first sign-in address waiting; ips
// are this device's addresses on the tunnel interface; error is the first
// network's problem; the exit node fields are those of the network that has
// one; peers stay empty.
type tunnelStatus struct {
	engineStatus
	Connections []connectionStatus `json:"connections"`
}

func (t *tunnel) publish() {
	if t.fatal.Load() {
		return
	}
	v := t.view.Load()
	t.mu.Lock()
	status := tunnelStatus{Connections: make([]connectionStatus, 0, len(t.members))}
	lanes := make([]*lane, 0, len(t.members))
	for _, m := range t.members {
		c := connectionStatus{ControlURL: m.cfg.ControlURL}
		switch {
		case m.status != nil:
			c.engineStatus = *m.status
		case m.e != nil:
			c.engineStatus = engineStatus{BackendState: ipn.Starting.String()}
		default:
			c.engineStatus = engineStatus{BackendState: ipn.Stopped.String(), Error: m.problem}
		}
		var l *lane
		if m.e != nil {
			l = v.laneOf(m.e)
		}
		status.Connections, lanes = append(status.Connections, c), append(lanes, l)
	}
	local := t.local
	t.mu.Unlock()

	known := []knownNetwork{}
	for i := range status.Connections {
		c := &status.Connections[i]
		for _, n := range c.Networks {
			if !slices.ContainsFunc(known, func(k knownNetwork) bool { return sameControl(k.ControlURL, n.ControlURL) }) {
				known = append(known, n)
			}
		}
		c.Networks = nil
		if c.IPs == nil {
			c.IPs = []string{}
		}
		// The addresses this device uses for the network's devices.
		peers := make([]peerStatus, len(c.Peers))
		for j, peer := range c.Peers {
			if l := lanes[i]; l != nil && !v.plain {
				shown, changed := make([]string, len(peer.IPs)), false
				for k, ip := range peer.IPs {
					shown[k] = ip
					if a, err := netip.ParseAddr(ip); err == nil {
						shown[k] = v.shown(l, a).String()
						changed = changed || shown[k] != ip
					}
				}
				if changed {
					peer.NetworkIPs, peer.IPs, c.StandIns = peer.IPs, shown, true
				}
			}
			peers[j] = peer
		}
		c.Peers = peers
	}

	if len(status.Connections) == 1 {
		status.engineStatus = status.Connections[0].engineStatus
	} else {
		whole := engineStatus{BackendState: ipn.Stopped.String(), IPs: []string{}, Peers: []peerStatus{}, AcceptRoutes: len(status.Connections) > 0}
		for _, a := range local {
			if a.IsValid() {
				whole.IPs = append(whole.IPs, a.String())
			}
		}
		rank := func(state string) int {
			return slices.Index([]string{ipn.Stopped.String(), ipn.NoState.String(), ipn.Starting.String(), ipn.NeedsLogin.String(), ipn.Running.String()}, state)
		}
		for i, c := range status.Connections {
			if i == 0 || rank(c.BackendState) > rank(whole.BackendState) {
				whole.BackendState = c.BackendState
			}
			if whole.AuthURL == "" {
				whole.AuthURL = c.AuthURL
			}
			if whole.Error == "" {
				whole.Error = c.Error
			}
			if whole.MagicDNSSuffix == "" {
				whole.MagicDNSSuffix = c.MagicDNSSuffix
			}
			if whole.ExitNodeID == "" && c.ExitNodeID != "" {
				whole.ExitNodeID, whole.ExitNodeAllowLANAccess = c.ExitNodeID, c.ExitNodeAllowLANAccess
			}
			whole.OffersExitNode = whole.OffersExitNode || c.OffersExitNode
			whole.ExitNodeApproved = whole.ExitNodeApproved || c.ExitNodeApproved
			whole.AcceptRoutes = whole.AcceptRoutes && c.AcceptRoutes
		}
		status.engineStatus = whole
	}
	status.Networks = known

	raw, err := json.Marshal(struct {
		Type   string       `json:"type"`
		Status tunnelStatus `json:"status"`
	}{"status", status})
	if err != nil || len(raw) > maxEventBytes {
		t.recordError(errors.New("status exceeds event limit"))
		return
	}
	t.putStatus(raw)
}

// target finds the network a request is for, and returns the request
// without its "network" field: {"network":"<controller address>", ...}. A
// tunnel with one network needs no name.
func (t *tunnel) target(raw []byte) (*engine, []byte, error) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		fields = map[string]json.RawMessage{}
	}
	name, named := fields["network"]
	rest := raw
	if named {
		delete(fields, "network")
		rest, _ = json.Marshal(fields)
	}
	select {
	case <-t.done:
		return nil, nil, io.EOF
	default:
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	var m *member
	if named {
		var address string
		if json.Unmarshal(name, &address) != nil {
			return nil, nil, errWhichNetwork
		}
		if m = t.find(address); m == nil {
			return nil, nil, errNotConnected
		}
	} else if len(t.members) == 1 {
		m = t.members[0]
	} else {
		return nil, nil, errWhichNetwork
	}
	if m.e == nil {
		return nil, nil, errors.New("the networking engine is not running")
	}
	return m.e, rest, nil
}

func (t *tunnel) others(e *engine) []*engine {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []*engine
	for _, m := range t.members {
		if m.e != nil && m.e != e {
			out = append(out, m.e)
		}
	}
	return out
}

// setExitNode chooses a network's exit node. The device's internet traffic
// has one way out, so choosing one ends the use of any other network's.
func (t *tunnel) setExitNode(raw []byte) error {
	e, rest, err := t.target(raw)
	if err != nil {
		return err
	}
	var request exitNodeRequest
	_ = json.Unmarshal(rest, &request)
	others := t.others(e)
	if request.ID != "" {
		for _, other := range others {
			if _, offering := other.exitNode(); offering {
				return errOfferingExit
			}
		}
	}
	if err := e.setExitNode(rest); err != nil || request.ID == "" {
		return err
	}
	for _, other := range others {
		if using, _ := other.exitNode(); using != "" {
			if err := other.setExitNode([]byte(`{"id":"","allowLAN":false}`)); err != nil {
				return err
			}
		}
	}
	return nil
}

func (t *tunnel) setAcceptRoutes(raw []byte) error {
	e, rest, err := t.target(raw)
	if err != nil {
		return err
	}
	return e.setAcceptRoutes(rest)
}

// setOfferExitNode offers this device as an exit node to one network. It is
// refused while the device uses an exit node of any network.
func (t *tunnel) setOfferExitNode(raw []byte) error {
	e, rest, err := t.target(raw)
	if err != nil {
		return err
	}
	var request struct {
		Offer bool `json:"offer"`
	}
	if json.Unmarshal(rest, &request) == nil && request.Offer {
		for _, other := range t.others(e) {
			if using, _ := other.exitNode(); using != "" {
				return errUsingExit
			}
		}
	}
	return e.setOfferExitNode(rest)
}

// submit takes a packet from the system.
func (t *tunnel) submit(p []byte) error {
	v := t.view.Load()
	if len(v.lanes) == 0 {
		return nil
	}
	if v.plain {
		return v.lanes[0].dev.inject(p)
	}
	if !validIPPacket(p) {
		return errors.New("invalid IPv4 or IPv6 packet")
	}
	p = bytes.Clone(p)
	l := v.outbound(p)
	if l == nil {
		return nil
	}
	return l.dev.send(p, true)
}

// toNative readies a packet from a network's engine for the system.
func (t *tunnel) toNative(e *engine, p []byte) bool {
	v := t.view.Load()
	if v.plain {
		return true
	}
	l := v.laneOf(e)
	return l != nil && v.inbound(l, p)
}

func (t *tunnel) readPacket(capacity int) ([]byte, int) {
	t.packetMu.Lock()
	defer t.packetMu.Unlock()
	select {
	case <-t.flow:
		t.packetHold = nil
		return nil, codeClosed
	default:
	}
	if t.packetHold == nil {
		select {
		case <-t.flow:
			return nil, codeClosed
		case t.packetHold = <-t.packets:
		}
	}
	t.deliveryMu.RLock()
	defer t.deliveryMu.RUnlock()
	select {
	case <-t.flow:
		t.packetHold = nil
		return nil, codeClosed
	default:
	}
	if len(t.packetHold) > capacity {
		return nil, codeSmall
	}
	out := t.packetHold
	t.packetHold = nil
	return out, len(out)
}

func (t *tunnel) stop() {
	t.stopOnce.Do(func() {
		close(t.done)
		t.closeFlow()
		t.mu.Lock()
		var engines []*engine
		for _, m := range t.members {
			if m.e != nil {
				engines = append(engines, m.e)
			}
		}
		t.mu.Unlock()
		// The save that failed was part of taking in a network map: let
		// that finish before the backends go (see settle).
		if at := t.failedAt.Load(); at != nil {
			time.Sleep(time.Until(at.Add(settle)))
		}
		var stopping sync.WaitGroup
		for _, e := range engines {
			stopping.Add(1)
			go func() {
				defer stopping.Done()
				e.stop()
			}()
		}
		stopping.Wait()
		t.lifeMu.Lock()
		defer t.lifeMu.Unlock()
		t.workers.Wait()
	})
}
