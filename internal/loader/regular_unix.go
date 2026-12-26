//go:build unix

package loader

import "syscall"

// A FIFO must not wait for a writer before we can inspect the open file.
const regularOpenFlags = syscall.O_NONBLOCK | syscall.O_NOCTTY
