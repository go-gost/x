package none

import (
	"crypto/cipher"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/go-gost/go-shadowsocks2/core"
	"github.com/go-gost/go-shadowsocks2/shadowaead"
	"github.com/go-gost/go-shadowsocks2/socks"
)

// Cipher is a no-op Shadowsocks cipher that passes data through without
// encryption. Like the none/plain/dummy method of other implementations, TCP
// streams and UDP packets are the target address followed by the raw payload,
// without salt or length prefix. The AEAD methods are only used by the TAP
// handler, which applies its own packet framing.
var Cipher core.ShadowCipher = &noneCipher{}

type noneCipher struct{}

// SaltSize returns a non-zero value so the go-shadowsocks2 bloom ring
// does not reject every connection as a repeated salt. The 16-byte salt
// is generated randomly and is not used for any actual key derivation.
func (noneCipher) SaltSize() int { return 16 }

// KeySize returns 0 since no encryption key is used.
func (noneCipher) KeySize() int { return 0 }

// NonceSize returns 0 since no nonce is used.
func (noneCipher) NonceSize() int { return 0 }

// TagSize returns 0 since no authentication tag is used.
func (noneCipher) TagSize() int { return 0 }

// Key returns nil.
func (noneCipher) Key() []byte { return nil }

// Keys returns nil.
func (noneCipher) Keys() [][]byte { return nil }

// FirstKey returns nil.
func (noneCipher) FirstKey() []byte { return nil }

// Encrypter returns a no-op AEAD.
func (noneCipher) Encrypter(key, salt []byte) (cipher.AEAD, error) {
	return noopAEAD{}, nil
}

// Decrypter returns a no-op AEAD.
func (noneCipher) Decrypter(key, salt []byte) (cipher.AEAD, error) {
	return noopAEAD{}, nil
}

// TCPConn wraps a net.Conn as a raw, unencrypted Shadowsocks stream.
func (c noneCipher) TCPConn(conn net.Conn, users []core.UserConfig, role int) core.TCPConn {
	return &rawConn{Conn: conn}
}

// NewUDPSessionManager creates a UDP session manager for raw, unencrypted
// Shadowsocks packets.
func (c noneCipher) NewUDPSessionManager(timeout time.Duration, users []core.UserConfig, windowSize, role int) core.UDPSessionManager {
	return &rawSessionManager{shadowaead.NewSessionManager(timeout)}
}

// rawConn is a TCP stream of [target address][payload...].
type rawConn struct {
	net.Conn
	target socks.Addr
}

func (c *rawConn) InitServer() error {
	target, err := socks.ReadAddr(c.Conn)
	if err != nil {
		return err
	}
	c.target = target
	return nil
}

func (c *rawConn) InitClient(target socks.Addr) error {
	c.target = target
	return nil
}

func (c *rawConn) ClientFirstWrite() error {
	_, err := c.Conn.Write(c.target)
	return err
}

func (c *rawConn) Target() socks.Addr { return c.target }
func (c *rawConn) ClientID() string   { return "" }

// rawSessionManager handles UDP packets of [address][payload].
type rawSessionManager struct {
	*shadowaead.SessionManager
}

func (m *rawSessionManager) ServerHandleInbound(b []byte, clientAddr netip.AddrPort) (core.UDPSession, socks.Addr, []byte, error) {
	target := socks.SplitAddr(b)
	if target == nil {
		return nil, nil, nil, shadowaead.ErrShortPacket
	}
	session := m.GetOrCreate(clientAddr, target)
	session.Touch()
	return session, target, b[len(target):], nil
}

func (m *rawSessionManager) ServerHandleOutbound(b []byte, target socks.Addr, session core.UDPSession) ([]byte, error) {
	session.Touch()
	return slices.Concat(target, b), nil
}

func (m *rawSessionManager) ClientHandleInbound(b []byte, target socks.Addr, clientAddr netip.AddrPort) (core.UDPSession, []byte, error) {
	session := m.GetOrCreate(clientAddr, target)
	session.Touch()
	return session, slices.Concat(target, b), nil
}

func (m *rawSessionManager) ClientHandleOutbound(b []byte, session core.UDPSession) ([]byte, error) {
	addr := socks.SplitAddr(b)
	if addr == nil {
		return nil, shadowaead.ErrShortPacket
	}
	session.Touch()
	return b[len(addr):], nil
}
