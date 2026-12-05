package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"tailscale.com/ipn"
)

// A tunnel that carries several networks keeps each network's sign-in in its
// own place in the store, under names that start "net/<place>/", so that the
// networks' backends, which run at the same time, never share a current
// profile. networksState lists the places.
//
// Before that, every sign-in was kept at the top of the store as a profile of
// one backend, and connecting meant switching profiles. Those entries stay
// where they are, for an older app. A network's place starts with a copy of
// them, and the engine picks its coordinator's sign-in from the copy as it
// did before (coordinator.go), so nobody signs in again.
const (
	networksState ipn.StateKey = "_covee-networks"
	placePrefix                = "net/"
)

type savedNetwork struct {
	// Key is the coordinator's Noise public key, which a network keeps when
	// its address changes; "" until the coordinator could be asked.
	Key string `json:"key"`
	// URL is the coordinator's address when this device last connected.
	URL string `json:"url"`
	// Block numbers the network's stand-in addresses (rewrite.go), so that
	// they are the same in every connection.
	Block byte `json:"block"`
}

var errAlreadyConnected = errors.New("This device is already connected to that network.")

// placeStore is one network's part of the store.
type placeStore struct {
	root   *keychainStore
	prefix string
}

func (s placeStore) ReadState(id ipn.StateKey) ([]byte, error) {
	return s.root.ReadState(ipn.StateKey(s.prefix + string(id)))
}

func (s placeStore) WriteState(id ipn.StateKey, value []byte) error {
	return s.root.WriteState(ipn.StateKey(s.prefix+string(id)), value)
}

func (t *tunnel) savedNetworks() map[string]savedNetwork {
	saved := map[string]savedNetwork{}
	if raw, err := t.store.ReadState(networksState); err == nil {
		if json.Unmarshal(raw, &saved) != nil {
			return map[string]savedNetwork{}
		}
	}
	return saved
}

// earlierNames lists the entries kept at the top of the store, from before
// networks had their own places.
func (t *tunnel) earlierNames() []string {
	return t.store.names(func(name string) bool {
		return !strings.HasPrefix(name, placePrefix) && name != string(networksState)
	})
}

// earlierKnows reports whether the sign-ins from before networks had their
// own places include one for the coordinator at address.
func (t *tunnel) earlierKnows(address string) bool {
	raw, err := t.store.ReadState(ipn.KnownProfilesStateKey)
	if err != nil {
		return false
	}
	var profiles map[string]struct{ ControlURL string }
	if json.Unmarshal(raw, &profiles) != nil {
		return false
	}
	for _, p := range profiles {
		if sameControl(p.ControlURL, address) {
			return true
		}
	}
	return false
}

func placeAt(saved map[string]savedNetwork, address string) string {
	for place, n := range saved {
		if sameControl(n.URL, address) {
			return place
		}
	}
	return ""
}

// stateFor chooses where the network keeps its sign-in. It runs as the
// network's engine starts, once the coordinator can be asked who it is.
//
// A coordinator is the same network under a new address when its key is the
// same, as after `covee rename`; an address this device has not seen is
// otherwise a new network, with a new sign-in. Telling the two apart needs
// the coordinator's key, so an unknown address needs the coordinator in
// reach, unless this device has no sign-in at all yet.
func (t *tunnel) stateFor(m *member, e *engine) (stateStore, error) {
	address := m.cfg.ControlURL
	t.mu.Lock()
	position := slices.Index(t.members, m)
	t.mu.Unlock()
	t.stateMu.Lock()
	saved := t.savedNetworks()
	needsKey := placeAt(saved, address) == "" && !t.earlierKnows(address) && len(saved)+len(t.earlierNames()) > 0
	t.stateMu.Unlock()
	key := ""
	if needsKey {
		var err error
		if key, err = e.fetchControlKey(address); err != nil {
			return nil, fmt.Errorf("could not reach %s to tell which network it is: %w", address, err)
		}
	}

	t.stateMu.Lock()
	defer t.stateMu.Unlock()
	saved = t.savedNetworks()
	place := placeAt(saved, address)
	if place == "" && key != "" {
		for candidate, n := range saved {
			if n.Key == key {
				place = candidate
			}
		}
	}
	entries, changed := map[string][]byte{}, false
	switch {
	case place == "":
		changed = true
		id := make([]byte, 6)
		if _, err := rand.Read(id); err != nil {
			return nil, err
		}
		place = hex.EncodeToString(id)
		saved[place] = savedNetwork{Key: key, URL: address, Block: freeBlock(saved, byte(position+1))}
		for _, name := range t.earlierNames() {
			if value, err := t.store.ReadState(ipn.StateKey(name)); err == nil {
				entries[placePrefix+place+"/"+name] = value
			}
		}
	case !sameControl(saved[place].URL, address):
		changed = true
		n := saved[place]
		n.URL = address
		saved[place] = n
	}
	block := saved[place].Block

	t.mu.Lock()
	inUse := map[byte]bool{}
	for _, other := range t.members {
		if other == m {
			continue
		}
		if other.place == place {
			t.mu.Unlock()
			return nil, errAlreadyConnected
		}
		if other.alias != nil {
			inUse[other.alias.block] = true
		}
	}
	// A block is the network's own while few networks are saved; past that,
	// one free in this connection.
	for candidate := byte(1); block == 0 || inUse[block]; candidate++ {
		if candidate > standInBlocks {
			t.mu.Unlock()
			return nil, errors.New("no stand-in addresses are left for another network")
		}
		if !inUse[candidate] {
			block = candidate
		}
	}
	m.place, m.alias = place, newAliases(block)
	t.refresh()
	t.mu.Unlock()

	if changed {
		raw, err := json.Marshal(saved)
		if err != nil {
			return nil, err
		}
		entries[string(networksState)] = raw
		if err := t.store.writeAll(entries); err != nil {
			return nil, err
		}
	}
	return placeStore{root: t.store, prefix: placePrefix + place + "/"}, nil
}

// freeBlock returns a stand-in block no saved network has, or 0: prefer
// when it is free, so that networks first connected together get theirs in
// the order the app lists them.
func freeBlock(saved map[string]savedNetwork, prefer byte) byte {
	taken := map[byte]bool{}
	for _, n := range saved {
		taken[n.Block] = true
	}
	if prefer >= 1 && prefer <= standInBlocks && !taken[prefer] {
		return prefer
	}
	for block := byte(1); block <= standInBlocks; block++ {
		if !taken[block] {
			return block
		}
	}
	return 0
}

// rememberKeys records the key of each connected coordinator whose place
// does not have it yet. It runs on the tunnel's ticker.
func (t *tunnel) rememberKeys() {
	t.mu.Lock()
	found := map[string]string{}
	for _, m := range t.members {
		if m.e != nil && m.place != "" {
			if key := m.e.controlKey.Load(); key != nil {
				found[m.place] = *key
			}
		}
	}
	t.mu.Unlock()
	if len(found) == 0 {
		return
	}
	t.stateMu.Lock()
	defer t.stateMu.Unlock()
	saved, changed := t.savedNetworks(), false
	for place, key := range found {
		if n, ok := saved[place]; ok && n.Key != key {
			n.Key, changed = key, true
			saved[place] = n
		}
	}
	if !changed {
		return
	}
	if raw, err := json.Marshal(saved); err == nil {
		_ = t.store.WriteState(networksState, raw)
	}
}
