package stun

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"hash/crc32"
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

// fromADevice reports whether a Covee server answers req. Its STUN service is
// Tailscale's, which wants a binding request that names the software
// "tailnode" and ends in a fingerprint of everything before it, and stays
// silent to anything else (stun.ParseBindingRequest in tailscale.com/net/stun).
func fromADevice(req []byte) bool {
	if len(req) < headerLen || binary.BigEndian.Uint16(req[0:]) != 0x0001 || binary.BigEndian.Uint32(req[4:]) != 0x2112A442 {
		return false
	}
	named, last, sum := false, uint16(0), uint32(0)
	for rest := req[headerLen:]; len(rest) > 0; {
		if len(rest) < 4 {
			return false
		}
		kind, size := binary.BigEndian.Uint16(rest[0:]), int(binary.BigEndian.Uint16(rest[2:]))
		padded := (size + 3) &^ 3
		if len(rest) < 4+padded {
			return false
		}
		value := rest[4 : 4+size]
		named = named || (kind == 0x8022 && string(value) == "tailnode")
		if kind == 0x8028 && size == 4 {
			sum = binary.BigEndian.Uint32(value)
		}
		last, rest = kind, rest[4+padded:]
	}
	return named && last == 0x8028 && sum == crc32.ChecksumIEEE(req[:len(req)-8])^0x5354554e
}

// answer is what a Covee server does with req: a success for a device's
// request, nothing for any other.
func answer(req []byte) []byte {
	if !fromADevice(req) {
		return nil
	}
	return success(req)
}

// success is the answer a Covee server gives: the request's transaction ID
// and the address it saw the request come from, which Headscale writes in
// its IPv6 form (family 2, sixteen bytes) for an IPv4 sender too.
func success(req []byte) []byte {
	attr := []byte{0x00, 0x20, 0x00, 0x14, 0x00, 0x02, 0x11, 0x2b,
		0x21, 0x12, 0xa4, 0x42, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0x59, 0x58, 0x5e, 0x12, 0xa4, 0x43}
	out := make([]byte, headerLen, headerLen+len(attr))
	binary.BigEndian.PutUint16(out[0:], bindingSuccess)
	binary.BigEndian.PutUint16(out[2:], uint16(len(attr)))
	binary.BigEndian.PutUint32(out[4:], magicCookie)
	copy(out[8:], req[8:headerLen])
	return append(out, attr...)
}

var quick = Client{Tries: 3, Wait: 150 * time.Millisecond}

// The request for transaction ID a0..ab as Tailscale 1.102.3's stun.Request
// builds it, the request Covee's devices send.
const devicesRequest = "000100142112a442a0a1a2a3a4a5a6a7a8a9aaab802200087461696c6e6f64658028000428a54bbb"

func TestRequestIsTheOneADeviceSends(t *testing.T) {
	id := [idLen]byte{0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab}
	if got := hex.EncodeToString(request(id)); got != devicesRequest {
		t.Fatalf("request:\n got  %s\n want %s", got, devicesRequest)
	}
	if !fromADevice(request(id)) {
		t.Fatal("the stand-in server would not answer a device's request")
	}
}

func TestProbeAcceptsTheServersAnswer(t *testing.T) {
	var got atomic.Value
	addr := serve(t, func(_ int, req []byte) []byte { got.Store(req); return answer(req) })
	if err := quick.Probe(context.Background(), addr); err != nil {
		t.Fatalf("a server that answers devices: %v", err)
	}
	if req := got.Load().([]byte); !fromADevice(req) {
		t.Fatalf("the request is not a device's: %x", req)
	}
}

// A healthy Covee server is silent to the plain binding request public STUN
// servers answer, so a check that sent one would call every server closed.
func TestAServerIsSilentToAPlainRequest(t *testing.T) {
	addr := serve(t, func(_ int, req []byte) []byte { return answer(req) })
	conn, err := net.Dial("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	plain := make([]byte, headerLen)
	binary.BigEndian.PutUint16(plain[0:], bindingRequest)
	binary.BigEndian.PutUint32(plain[4:], magicCookie)
	copy(plain[8:], "plainrequest")
	conn.SetDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := conn.Write(plain); err != nil {
		t.Fatal(err)
	}
	if n, err := conn.Read(make([]byte, 1500)); err == nil {
		t.Fatalf("a plain request got %d bytes back", n)
	}
	if err := quick.Probe(context.Background(), addr); err != nil {
		t.Fatalf("the same server, asked as a device: %v", err)
	}
}

func TestProbeAsksAgainAfterALostPacket(t *testing.T) {
	var asked atomic.Int32
	addr := serve(t, func(n int, req []byte) []byte {
		asked.Store(int32(n))
		if n == 1 {
			return nil
		}
		return answer(req)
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
		"a plain request's echo":   func(req []byte) []byte { return req[:headerLen] },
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
