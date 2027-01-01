//go:build !windows

package udp

import "syscall"

// datagramErrnos are the errors sendto(2) returns for one destination on a
// UDP socket. The socket stays usable for every other destination.
var datagramErrnos = []error{
	syscall.EINVAL,        // unspecified address or port 0 (Linux)
	syscall.ENETUNREACH,   // no route, e.g. IPv6 on an IPv4-only host
	syscall.EHOSTUNREACH,  // host unreachable; unspecified address (macOS)
	syscall.EHOSTDOWN,     // neighbour discovery failed (BSD, macOS)
	syscall.EADDRNOTAVAIL, // destination cannot be used from this socket
	syscall.EAFNOSUPPORT,  // address family the socket does not speak
	syscall.EPERM,         // refused by a local firewall rule
	syscall.EACCES,        // broadcast without SO_BROADCAST
	syscall.EMSGSIZE,      // datagram larger than the path allows
	syscall.ENOBUFS,       // interface queue full for this send
}
