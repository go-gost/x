package udp

import (
	"net"
	"os"
	"sync"
	"time"

	"github.com/go-gost/core/common/bufpool"
)

type redirConn struct {
	net.Conn
	readMu       sync.Mutex // Only one socket read owns the idle deadline.
	mu           sync.Mutex
	bufs         [][]byte
	ttl          time.Duration
	readDeadline time.Time
	idleDeadline time.Time
}

func (c *redirConn) Read(b []byte) (n int, err error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	c.mu.Lock()
	if !c.readDeadline.IsZero() && !time.Now().Before(c.readDeadline) {
		c.mu.Unlock()
		return 0, os.ErrDeadlineExceeded
	}
	if len(c.bufs) > 0 {
		d := c.bufs[0]
		c.bufs = c.bufs[1:]
		c.mu.Unlock()
		n = copy(b, d)
		bufpool.Put(d)
		return n, nil
	}
	if c.ttl > 0 {
		c.idleDeadline = time.Now().Add(c.ttl)
	}
	err = c.applyReadDeadlineLocked(c.readDeadline)
	c.mu.Unlock()
	if err == nil {
		n, err = c.Conn.Read(b)
	}
	c.mu.Lock()
	c.idleDeadline = time.Time{}
	c.mu.Unlock()
	return n, err
}

// Serialize socket deadline updates with Read's setup, but never hold mu
// during the blocking read. Updating the caller deadline must not restart TTL.
func (c *redirConn) applyReadDeadlineLocked(t time.Time) error {
	if idle := c.idleDeadline; !idle.IsZero() && (t.IsZero() || idle.Before(t)) {
		t = idle
	}
	return c.Conn.SetReadDeadline(t)
}

// Keep the read side in sync when callers set or clear both deadlines.
func (c *redirConn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

func (c *redirConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.applyReadDeadlineLocked(t); err != nil {
		return err
	}
	c.readDeadline = t
	return nil
}

func (c *redirConn) Close() error {
	c.mu.Lock()
	bufs := c.bufs
	c.bufs = nil
	c.mu.Unlock()
	for _, d := range bufs {
		bufpool.Put(d)
	}
	return c.Conn.Close()
}

func (c *redirConn) Write(b []byte) (n int, err error) {
	if c.ttl > 0 {
		c.SetWriteDeadline(time.Now().Add(c.ttl))
		defer c.SetWriteDeadline(time.Time{})
	}
	return c.Conn.Write(b)
}
