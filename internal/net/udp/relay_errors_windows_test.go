//go:build windows

package udp

import (
	"syscall"

	"golang.org/x/sys/windows"
)

var unreachableErrno = windows.WSAEHOSTUNREACH

var recoverableErrnos = map[string]syscall.Errno{
	"WSAEINVAL":        windows.WSAEINVAL,
	"WSAENETUNREACH":   windows.WSAENETUNREACH,
	"WSAEHOSTUNREACH":  windows.WSAEHOSTUNREACH,
	"WSAEHOSTDOWN":     windows.WSAEHOSTDOWN,
	"WSAEADDRNOTAVAIL": windows.WSAEADDRNOTAVAIL,
	"WSAEAFNOSUPPORT":  windows.WSAEAFNOSUPPORT,
	"WSAEACCES":        windows.WSAEACCES,
	"WSAEMSGSIZE":      windows.WSAEMSGSIZE,
	"WSAENOBUFS":       windows.WSAENOBUFS,
}
