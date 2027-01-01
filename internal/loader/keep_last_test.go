package loader

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
)

var errRead = errors.New("read failed")

type stubLoader struct {
	r      io.Reader
	err    error
	closed bool
}

func (l *stubLoader) Load(context.Context) (io.Reader, error) { return l.r, l.err }

func (l *stubLoader) Close() error {
	l.closed = true
	return nil
}

type stubLister struct {
	stubLoader
	list []string
}

func (l *stubLister) List(context.Context) ([]string, error) { return l.list, l.err }

func checkLoad(t *testing.T, l Loader, want string, wantErr error) {
	t.Helper()
	r, err := l.Load(context.Background())
	if !errors.Is(err, wantErr) {
		t.Fatalf("error: got %v, want %v", err, wantErr)
	}
	data, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != want {
		t.Fatalf("got %q, want %q", data, want)
	}
}

func checkList(t *testing.T, l Loader, want []string, wantErr error) {
	t.Helper()
	list, err := l.(Lister).List(context.Background())
	if !errors.Is(err, wantErr) {
		t.Fatalf("error: got %v, want %v", err, wantErr)
	}
	if !slices.Equal(list, want) {
		t.Fatalf("got %q, want %q", list, want)
	}
}

func TestKeepLast_Load(t *testing.T) {
	s := &stubLoader{err: errRead}
	l := KeepLast(s)
	checkLoad(t, l, "", errRead)

	s.r, s.err = strings.NewReader("a"), nil
	checkLoad(t, l, "a", nil)

	// The kept data can be read more than once.
	s.r, s.err = nil, errRead
	checkLoad(t, l, "a", errRead)
	checkLoad(t, l, "a", errRead)

	// The source opens but breaks off in the middle.
	s.r, s.err = io.MultiReader(strings.NewReader("b"), iotest.ErrReader(errRead)), nil
	checkLoad(t, l, "a", errRead)

	// An empty source is not a failure.
	s.r, s.err = strings.NewReader(""), nil
	checkLoad(t, l, "", nil)
	s.r, s.err = nil, errRead
	checkLoad(t, l, "", errRead)
}

func TestKeepLast_List(t *testing.T) {
	s := &stubLister{list: []string{"partial"}, stubLoader: stubLoader{err: errRead}}
	l := KeepLast(s)
	checkList(t, l, []string{"partial"}, errRead)

	s.list, s.err = []string{"a", "b"}, nil
	checkList(t, l, []string{"a", "b"}, nil)

	s.list, s.err = []string{"partial"}, errRead
	checkList(t, l, []string{"a", "b"}, errRead)

	s.list, s.err = nil, nil
	checkList(t, l, nil, nil)
	s.err = errRead
	checkList(t, l, nil, errRead)
}

func TestKeepLast_FileRemovedAndRestored(t *testing.T) {
	name := filepath.Join(t.TempDir(), "data")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	write("a\nb\n")
	l := KeepLast(FileLoader(name))
	checkList(t, l, []string{"a", "b"}, nil)

	if err := os.Remove(name); err != nil {
		t.Fatal(err)
	}
	checkList(t, l, []string{"a", "b"}, os.ErrNotExist)

	write("c\n")
	checkList(t, l, []string{"c"}, nil)
}

func TestKeepLast_Wrapping(t *testing.T) {
	if l := KeepLast(nil); l != nil {
		t.Errorf("nil loader: got %v", l)
	}
	if _, ok := KeepLast(&stubLoader{}).(Lister); ok {
		t.Error("a plain loader must not become a Lister")
	}

	s := &stubLister{}
	if err := KeepLast(s).Close(); err != nil {
		t.Fatal(err)
	}
	if !s.closed {
		t.Error("Close was not passed to the wrapped loader")
	}
}
