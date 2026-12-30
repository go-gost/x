//go:build windows

package udp

import "golang.org/x/sys/windows"

// datagramErrnos are the Winsock errors sendto returns for one destination on
// a UDP socket. The socket stays usable for every other destination.
var datagramErrnos = []error{
	windows.WSAEINVAL,
	windows.WSAENETUNREACH,
	windows.WSAEHOSTUNREACH,
	windows.WSAEHOSTDOWN,
	windows.WSAEADDRNOTAVAIL,
	windows.WSAEAFNOSUPPORT,
	windows.WSAEACCES,
	windows.WSAEMSGSIZE,
	windows.WSAENOBUFS,
}
