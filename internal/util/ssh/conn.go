package ssh

import (
	"errors"
	"net"
	"time"

	"golang.org/x/crypto/ssh"
)

var errDeadlineNotSupported = errors.New("deadline not supported")

// a dummy ssh client conn used by client connector
type ClientConn struct {
	net.Conn
	client *ssh.Client
}

func NewClientConn(session *Session) net.Conn {
	return &ClientConn{
		Conn:   session.Conn,
		client: session.client,
	}
}

func (c *ClientConn) Client() *ssh.Client {
	return c.client
}

type sshConn struct {
	conn    net.Conn
	channel ssh.Channel
}

func NewConn(conn net.Conn, channel ssh.Channel) net.Conn {
	return &sshConn{
		conn:    conn,
		channel: channel,
	}
}

func (c *sshConn) Read(b []byte) (n int, err error) {
	return c.channel.Read(b)
}

func (c *sshConn) Write(b []byte) (n int, err error) {
	return c.channel.Write(b)
}

func (c *sshConn) Close() error {
	return c.channel.Close()
}

func (c *sshConn) LocalAddr() net.Addr {
	if c.conn == nil {
		return nil
	}
	return c.conn.LocalAddr()
}

func (c *sshConn) RemoteAddr() net.Addr {
	if c.conn == nil {
		return nil
	}
	return c.conn.RemoteAddr()
}

func (c *sshConn) SetDeadline(t time.Time) error {
	return &net.OpError{Op: "set", Net: "ssh", Source: c.LocalAddr(), Addr: c.RemoteAddr(), Err: errDeadlineNotSupported}
}

func (c *sshConn) SetReadDeadline(t time.Time) error {
	return &net.OpError{Op: "set", Net: "ssh", Source: c.LocalAddr(), Addr: c.RemoteAddr(), Err: errDeadlineNotSupported}
}

func (c *sshConn) SetWriteDeadline(t time.Time) error {
	return &net.OpError{Op: "set", Net: "ssh", Source: c.LocalAddr(), Addr: c.RemoteAddr(), Err: errDeadlineNotSupported}
}
