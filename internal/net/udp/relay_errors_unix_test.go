//go:build !windows

package udp

import "syscall"

var unreachableErrno = syscall.EHOSTUNREACH

var recoverableErrnos = map[string]syscall.Errno{
	"EINVAL":        syscall.EINVAL,
	"ENETUNREACH":   syscall.ENETUNREACH,
	"EHOSTUNREACH":  syscall.EHOSTUNREACH,
	"EHOSTDOWN":     syscall.EHOSTDOWN,
	"EADDRNOTAVAIL": syscall.EADDRNOTAVAIL,
	"EAFNOSUPPORT":  syscall.EAFNOSUPPORT,
	"EPERM":         syscall.EPERM,
	"EACCES":        syscall.EACCES,
	"EMSGSIZE":      syscall.EMSGSIZE,
	"ENOBUFS":       syscall.ENOBUFS,
}
