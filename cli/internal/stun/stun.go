// Package stun asks a STUN server for an answer over UDP. A Covee device asks
// the network's server the same on UDP 3478, to learn the address the
// internet sees it at; two devices that both know theirs can connect to each
// other directly. A server that does not answer leaves them its relay only.
package stun

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"
)

const (
	bindingRequest = 0x0001
	bindingSuccess = 0x0101
	magicCookie    = 0x2112A442
	headerLen      = 20
)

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

// Probe sends binding requests to addr (host:port) over UDP and returns nil
// once the server answers one of them.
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
		req := make([]byte, headerLen)
		binary.BigEndian.PutUint16(req[0:], bindingRequest)
		binary.BigEndian.PutUint32(req[4:], magicCookie)
		if _, err := rand.Read(req[8:]); err != nil {
			return err
		}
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
