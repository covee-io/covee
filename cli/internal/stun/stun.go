// Package stun asks a network's server for a STUN answer over UDP, the way a
// Covee device does. A device asks on UDP 3478 to learn the address the
// internet sees it at; two devices that both know theirs can connect to each
// other directly. A server that does not answer leaves them its relay only.
//
// The server's STUN service is Tailscale's (Headscale runs it), and it stays
// silent to a request that does not name the software "tailnode" and end in a
// fingerprint. A plain binding request, which public STUN servers answer,
// gets nothing from a healthy Covee server, so Probe sends a device's.
package stun

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"net"
	"syscall"
	"time"
)

const (
	bindingRequest = 0x0001
	bindingSuccess = 0x0101
	magicCookie    = 0x2112A442
	headerLen      = 20
	idLen          = 12

	attrSoftware    = 0x8022
	attrFingerprint = 0x8028
	software        = "tailnode" // what Tailscale's devices, and so Covee's, call themselves
	fingerprintMask = 0x5354554e
)

// request builds a device's binding request with transaction ID id: the
// header, the SOFTWARE attribute, and a FINGERPRINT of everything before it.
func request(id [idLen]byte) []byte {
	req := make([]byte, 0, headerLen+4+len(software)+8)
	req = binary.BigEndian.AppendUint16(req, bindingRequest)
	req = binary.BigEndian.AppendUint16(req, uint16(4+len(software)+8)) // bytes after the header
	req = binary.BigEndian.AppendUint32(req, magicCookie)
	req = append(req, id[:]...)
	req = binary.BigEndian.AppendUint16(req, attrSoftware)
	req = binary.BigEndian.AppendUint16(req, uint16(len(software)))
	req = append(req, software...)
	sum := crc32.ChecksumIEEE(req) ^ fingerprintMask
	req = binary.BigEndian.AppendUint16(req, attrFingerprint)
	req = binary.BigEndian.AppendUint16(req, 4)
	return binary.BigEndian.AppendUint32(req, sum)
}

// Client says how often to ask and how long to wait for each answer. UDP may
// lose a packet, so one unanswered request proves nothing.
type Client struct {
	Tries int
	Wait  time.Duration
}

// Default asks three times and waits a second and a half each time.
var Default = Client{Tries: 3, Wait: 1500 * time.Millisecond}

// Probe asks addr (host:port) with Default.
func Probe(ctx context.Context, addr string) error { return Default.Probe(ctx, addr) }

// Probe sends a device's binding requests to addr (host:port) over UDP and
// returns nil once the server answers one of them.
func (c Client) Probe(ctx context.Context, addr string) error {
	var d net.Dialer
	// The network's public address is IPv4 (setup asks for no other).
	conn, err := d.DialContext(ctx, "udp4", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	refused := false
	buf := make([]byte, 1500)
	for try := 0; try < c.Tries; try++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		var id [idLen]byte
		if _, err := rand.Read(id[:]); err != nil {
			return err
		}
		req := request(id)
		deadline := time.Now().Add(c.Wait)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		if err := conn.SetDeadline(deadline); err != nil {
			return err
		}
		if _, err := conn.Write(req); err != nil {
			refused = refused || errors.Is(err, syscall.ECONNREFUSED)
			continue
		}
		for {
			n, err := conn.Read(buf)
			if err != nil {
				refused = refused || errors.Is(err, syscall.ECONNREFUSED)
				break
			}
			if answers(buf[:n], req) {
				return nil
			}
			// Not the answer to this request; keep waiting for it.
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if refused {
		return errors.New("nothing listens on that port")
	}
	return fmt.Errorf("no answer to %d requests", c.Tries)
}

// answers reports whether msg is a binding success for req.
func answers(msg, req []byte) bool {
	if len(msg) < headerLen || binary.BigEndian.Uint16(msg[0:]) != bindingSuccess || binary.BigEndian.Uint32(msg[4:]) != magicCookie {
		return false
	}
	if int(binary.BigEndian.Uint16(msg[2:])) != len(msg)-headerLen {
		return false
	}
	return string(msg[8:headerLen]) == string(req[8:headerLen])
}
