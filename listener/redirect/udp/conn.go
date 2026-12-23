package udp

import (
	"net"
	"sync"
	"time"

	"github.com/go-gost/core/common/bufpool"
)

type redirConn struct {
	net.Conn
	mu           sync.Mutex
	bufs         [][]byte
	ttl          time.Duration
	readDeadline time.Time
}

func (c *redirConn) Read(b []byte) (n int, err error) {
	c.mu.Lock()
	if len(c.bufs) > 0 {
		d := c.bufs[0]
		c.bufs = c.bufs[1:]
		c.mu.Unlock()
		n = copy(b, d)
		bufpool.Put(d)
		return n, nil
	}
	deadline := c.readDeadline
	ttl := c.ttl
	c.mu.Unlock()

	if ttl > 0 {
		idle := time.Now().Add(ttl)
		if deadline.IsZero() || idle.Before(deadline) {
			deadline = idle
		}
	}
	if err = c.Conn.SetReadDeadline(deadline); err != nil {
		return 0, err
	}
	return c.Conn.Read(b)
}

// SetReadDeadline records the caller's deadline instead of forwarding it:
// Read has to combine it with the flow TTL, otherwise its own idle timeout
// would overwrite a shorter sniff timeout set by the handler.
func (c *redirConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.mu.Unlock()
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
