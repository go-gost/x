package loader

import (
	"bytes"
	"context"
	"io"
	"sync"
)

// KeepLast wraps l so that a failed read returns the data of the last
// successful read together with the error. Until a read has succeeded, a
// failed read returns whatever l returned. The result implements Lister only
// if l does. A nil l is returned as is.
func KeepLast(l Loader) Loader {
	if l == nil {
		return nil
	}
	kl := &keepLastLoader{Loader: l}
	if lister, ok := l.(Lister); ok {
		return &keepLastLister{keepLastLoader: kl, lister: lister}
	}
	return kl
}

type keepLastLoader struct {
	Loader
	last keepLast[[]byte]
}

func (l *keepLastLoader) Load(ctx context.Context) (io.Reader, error) {
	var data []byte
	r, err := l.Loader.Load(ctx)
	if r != nil {
		b, er := io.ReadAll(r)
		if err == nil {
			err = er
		}
		data = b
	}
	data, err = l.last.update(data, err)
	return bytes.NewReader(data), err
}

type keepLastLister struct {
	*keepLastLoader
	lister Lister
	last   keepLast[[]string]
}

func (l *keepLastLister) List(ctx context.Context) ([]string, error) {
	return l.last.update(l.lister.List(ctx))
}

// keepLast holds the value of the last successful read.
type keepLast[T any] struct {
	mu    sync.Mutex
	value T
	ok    bool
}

func (k *keepLast[T]) update(v T, err error) (T, error) {
	k.mu.Lock()
	defer k.mu.Unlock()

	if err == nil {
		k.value, k.ok = v, true
	} else if k.ok {
		v = k.value
	}
	return v, err
}
