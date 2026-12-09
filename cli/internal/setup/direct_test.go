package setup

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
)

// closed is the check's answer for a server whose UDP 3478 lets nothing in.
func closed(context.Context, string) error { return errors.New("no answer to 3 requests") }

// noHTTPS is a computer the server's TCP 443 does not answer either.
func noHTTPS() *http.Client {
	return &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("dial tcp 203.0.113.9:443: i/o timeout")
	})}
}

func TestSetupChecksThatDevicesCanFindADirectRoute(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	var asked []string
	h.env.STUN = func(_ context.Context, addr string) error { asked = append(asked, addr); return nil }
	h.env.Ask = h.answers(nil)
	if err := Run(ctx, h.env, Options{Network: "home"}); err != nil {
		t.Fatalf("setup: %v\n%s", err, h.out)
	}
	if len(asked) != 1 || asked[0] != "control.coveetest.io:3478" {
		t.Fatalf("setup asked %v, not the network's own name on UDP 3478", asked)
	}
	if out := h.out.String(); !strings.Contains(out, "From this computer: UDP 3478 answers, so devices can connect to each other directly.") ||
		strings.Contains(out, "does not answer") {
		t.Fatalf("an open port is not reported as open:\n%s", out)
	}
}

func TestSetupSaysWhenUDP3478IsClosed(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.env.STUN = closed
	h.env.Ask = h.answers(nil)
	// The network still works through its relay, so setup finishes.
	if err := Run(ctx, h.env, Options{Network: "home"}); err != nil {
		t.Fatalf("setup: %v\n%s", err, h.out)
	}
	if n, err := h.env.Records.Load("home"); err != nil || !n.Done("verify") {
		t.Fatalf("setup did not finish: %v", err)
	}
	out := h.out.String()
	for _, want := range []string{
		"From this computer: UDP 3478 on control.coveetest.io does not answer (no answer to 3 requests).",
		"goes through this server's relay",
		"Open UDP 3478 to the server in your router or firewall.",
		"Then check with `covee status home`.",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("setup does not say %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "devices can connect to each other directly") {
		t.Fatalf("a closed port is reported as open:\n%s", out)
	}
}

func TestSetupDoesNotJudgeUDP3478FromInsideTheServersNetwork(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	asked := 0
	h.env.STUN = func(context.Context, string) error { asked++; return errors.New("no answer to 3 requests") }
	h.env.HTTP = noHTTPS()
	h.env.Ask = h.answers(nil)
	if err := Run(ctx, h.env, Options{Network: "home"}); err != nil {
		t.Fatalf("setup: %v\n%s", err, h.out)
	}
	out := h.out.String()
	if asked != 0 || strings.Contains(out, "UDP 3478 on control.coveetest.io does not answer") {
		t.Fatalf("a computer that can't reach the server's HTTPS judged its UDP port (%d requests):\n%s", asked, out)
	}
	if !strings.Contains(out, "UDP 3478 could not be checked from here either; `covee status home` checks it") {
		t.Fatalf("setup does not say that UDP 3478 is unchecked:\n%s", out)
	}
}

func TestStatusReportsDirectConnections(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.env.Ask = h.answers(nil)
	if err := Run(ctx, h.env, Options{Network: "home"}); err != nil {
		t.Fatalf("setup: %v\n%s", err, h.out)
	}
	reachable := h.env.HTTP

	h.out.Reset()
	var asked []string
	h.env.STUN = func(_ context.Context, addr string) error { asked = append(asked, addr); return nil }
	if err := Status(ctx, h.env, "home"); err != nil {
		t.Fatalf("status: %v\n%s", err, h.out)
	}
	if out := h.out.String(); len(asked) != 1 || asked[0] != "control.coveetest.io:3478" ||
		!strings.Contains(out, "  Direct connections: UDP 3478 answers from this computer, so devices can connect to each other directly\n") {
		t.Fatalf("status with the port open (asked %v):\n%s", asked, out)
	}

	h.out.Reset()
	h.env.STUN = closed
	if err := Status(ctx, h.env, "home"); err != nil {
		t.Fatalf("status with the port closed: %v\n%s", err, h.out)
	}
	out := h.out.String()
	for _, want := range []string{
		"  Direct connections: UDP 3478 does not answer from this computer (no answer to 3 requests)\n",
		"goes through this server's relay",
		"Open UDP 3478 to the server in your router or firewall.",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("status with the port closed does not say %q:\n%s", want, out)
		}
	}
	// The rest of the status still follows.
	if strings.Contains(out, "devices can connect to each other directly") || !strings.Contains(out, "Console in the network:") {
		t.Fatalf("status with the port closed:\n%s", out)
	}

	// Inside the server's own network neither port answers at the public
	// address, which says nothing about the port.
	h.out.Reset()
	h.env.HTTP = noHTTPS()
	if err := Status(ctx, h.env, "home"); err != nil {
		t.Fatalf("status from inside the server's network: %v\n%s", err, h.out)
	}
	out = h.out.String()
	if !strings.Contains(out, "  Direct connections: not checked, because control.coveetest.io does not answer this computer on TCP 443 either.\n") ||
		!strings.Contains(out, "Run `covee status home` on a computer outside the server's network.") ||
		strings.Contains(out, "UDP 3478 does not answer") || strings.Contains(out, "Open UDP 3478") {
		t.Fatalf("status from inside the server's network:\n%s", out)
	}
	h.env.HTTP = reachable
}
