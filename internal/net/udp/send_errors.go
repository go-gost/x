package udp

import (
	"errors"
	"net"
	"strings"
)

// isRecoverableSendError reports whether err belongs to a single datagram
// rather than to the conn: a destination that cannot be resolved or reached.
// An errno counts only when a UDP socket returned it; a stream transport
// carrying the datagrams uses the same errnos for a dead peer.
func isRecoverableSendError(err error) bool {
	if errors.Is(err, ErrUnresolved) {
		return true
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	var addrErr *net.AddrError
	if errors.As(err, &addrErr) {
		return true
	}
	var opErr *net.OpError
	if !errors.As(err, &opErr) || !strings.HasPrefix(opErr.Net, "udp") {
		return false
	}
	for _, errno := range datagramErrnos {
		if errors.Is(err, errno) {
			return true
		}
	}
	return false
}
