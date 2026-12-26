package loader

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
)

type fileLoader struct {
	filename    string
	regularOnly bool
}

// FileLoader loads data from file.
func FileLoader(filename string) Loader {
	return &fileLoader{
		filename: filename,
	}
}

// RegularFileLoader follows administrator-configured paths, including symlinks.
// It checks the file type on every open, without confining paths to a directory.
func RegularFileLoader(filename string) Loader {
	return &fileLoader{filename: filename, regularOnly: true}
}

func (l *fileLoader) open() (*os.File, error) {
	if !l.regularOnly {
		return os.Open(l.filename)
	}
	// Avoid opening known devices. This preflight alone cannot authorize a read.
	before, err := os.Stat(l.filename)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("expected a regular file: %s", l.filename)
	}
	return openRegularFile(l.filename, before)
}

func openRegularFile(name string, before os.FileInfo) (*os.File, error) {
	f, err := os.OpenFile(name, os.O_RDONLY|regularOpenFlags, 0)
	if err != nil {
		return nil, err
	}
	// Check the same descriptor that Load or List will read.
	info, err := f.Stat()
	if err == nil && (!info.Mode().IsRegular() || !os.SameFile(before, info)) {
		err = fmt.Errorf("file changed while opening: %s", name)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func (l *fileLoader) readFile() ([]byte, error) {
	if !l.regularOnly {
		return os.ReadFile(l.filename)
	}
	f, err := l.open()
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

func (l *fileLoader) Load(ctx context.Context) (io.Reader, error) {
	data, err := l.readFile()
	if err != nil {
		return nil, err
	}
	return bytes.NewReader(data), nil
}

// List implements Lister interface{}
func (l *fileLoader) List(ctx context.Context) (list []string, err error) {
	f, err := l.open()
	if err != nil {
		return
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		list = append(list, scanner.Text())
	}
	err = scanner.Err()

	return
}

func (l *fileLoader) Close() error {
	return nil
}
