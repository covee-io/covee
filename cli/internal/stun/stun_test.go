package stun

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// serve runs a UDP server on loopback that hands every request to reply and
// sends back what it returns (nothing for nil). It returns the server's address.
func serve(t *testing.T, reply func(n int, req []byte) []byte) string {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 1500)
		for n := 1; ; n++ {
			size, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if out := reply(n, append([]byte(nil), buf[:size]...)); out != nil {
				conn.WriteTo(out, from)
			}
		}
	}()
	return conn.LocalAddr().String()
}

// success is the answer a STUN server gives: the request's transaction ID
// and the address it saw the request come from.
func success(req []byte) []byte {
	attr := []byte{0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0x11, 0x2b, 0x5e, 0x12, 0xa4, 0x43}
	out := make([]byte, headerLen, headerLen+len(attr))
	binary.BigEndian.PutUint16(out[0:], bindingSuccess)
	binary.BigEndian.PutUint16(out[2:], uint16(len(attr)))
	binary.BigEndian.PutUint32(out[4:], magicCookie)
	copy(out[8:], req[8:headerLen])
	return append(out, attr...)
}

var quick = Client{Tries: 3, Wait: 150 * time.Millisecond}

func TestProbeAcceptsTheServersAnswer(t *testing.T) {
	var got atomic.Value
	addr := serve(t, func(_ int, req []byte) []byte { got.Store(req); return success(req) })
	if err := quick.Probe(context.Background(), addr); err != nil {
		t.Fatalf("a server that answers: %v", err)
	}
	req := got.Load().([]byte)
	if len(req) != headerLen || binary.BigEndian.Uint16(req[0:]) != bindingRequest || binary.BigEndian.Uint16(req[2:]) != 0 ||
		binary.BigEndian.Uint32(req[4:]) != magicCookie {
		t.Fatalf("the request is not a STUN binding request: %x", req)
	}
}

func TestProbeAsksAgainAfterALostPacket(t *testing.T) {
	var asked atomic.Int32
	addr := serve(t, func(n int, req []byte) []byte {
		asked.Store(int32(n))
		if n == 1 {
			return nil
		}
		return success(req)
	})
	if err := quick.Probe(context.Background(), addr); err != nil || asked.Load() != 2 {
		t.Fatalf("one lost packet: %v after %d requests", err, asked.Load())
	}
}

func TestProbeReportsAServerThatStaysSilent(t *testing.T) {
	var asked atomic.Int32
	addr := serve(t, func(n int, _ []byte) []byte { asked.Store(int32(n)); return nil })
	start := time.Now()
	err := quick.Probe(context.Background(), addr)
	if err == nil || !strings.Contains(err.Error(), "no answer to 3 requests") || asked.Load() != 3 {
		t.Fatalf("a silent server: %v after %d requests", err, asked.Load())
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("three tries of 150 ms took %s", took)
	}
}

func TestProbeIgnoresWhatIsNotItsAnswer(t *testing.T) {
	for name, reply := range map[string]func(req []byte) []byte{
		"another request's answer": func(req []byte) []byte { out := success(req); out[9] ^= 0xff; return out },
		"an error answer":          func(req []byte) []byte { out := success(req); binary.BigEndian.PutUint16(out[0:], 0x0111); return out },
		"no magic cookie":          func(req []byte) []byte { out := success(req); out[4] = 0; return out },
		"a wrong length":           func(req []byte) []byte { return success(req)[:headerLen+4] },
		"too short":                func(req []byte) []byte { return success(req)[:headerLen-1] },
		"the request echoed":       func(req []byte) []byte { return req },
	} {
		addr := serve(t, func(_ int, req []byte) []byte { return reply(req) })
		if err := (Client{Tries: 1, Wait: 150 * time.Millisecond}).Probe(context.Background(), addr); err == nil {
			t.Errorf("%s passed as the server's answer", name)
		}
	}
}

func TestProbeReportsAClosedPort(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := conn.LocalAddr().String()
	conn.Close()
	if err := quick.Probe(context.Background(), addr); err == nil {
		t.Fatal("a closed port passed")
	}
}

func TestProbeStopsWhenCancelled(t *testing.T) {
	addr := serve(t, func(int, []byte) []byte { return nil })
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := Client{Tries: 3, Wait: 5 * time.Second}.Probe(ctx, addr)
	if err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("a cancelled check: %v after %s", err, time.Since(start))
	}
}
