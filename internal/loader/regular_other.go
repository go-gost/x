//go:build !unix

package loader

// No portable nonblocking open. The descriptor check still precedes all reads.
const regularOpenFlags = 0
