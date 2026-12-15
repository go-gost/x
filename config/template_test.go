package config

import (
	"os"
	"path/filepath"
	"testing"
)

// TestIsTemplateFile_AtomicReplace registers template.yaml, replaces it
// atomically (new inode), and checks that a symlink to it is still treated
// as the template.
func TestIsTemplateFile_AtomicReplace(t *testing.T) {
	dir := t.TempDir()
	tmpl := filepath.Join(dir, "template.yaml")
	link := filepath.Join(dir, "gost.yaml")
	if err := os.WriteFile(tmpl, []byte("a: ${X}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(tmpl, link); err != nil {
		t.Skipf("symlink: %v", err)
	}
	MarkTemplateFile(tmpl)
	if !IsTemplateFile(link) {
		t.Fatal("symlink to template not detected before replacement")
	}

	next := filepath.Join(dir, "template.yaml.new")
	if err := os.WriteFile(next, []byte("a: ${Y}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(next, tmpl); err != nil {
		t.Fatal(err)
	}
	if !IsTemplateFile(link) {
		t.Fatal("symlink to template not detected after atomic replacement")
	}
	if IsTemplateFile(filepath.Join(dir, "other.yaml")) {
		t.Fatal("unrelated path reported as template")
	}
}

func TestFindConfigFile(t *testing.T) {
	first, second := t.TempDir(), t.TempDir()
	t.Setenv("GOST_TEST_CFGDIR", second)
	paths := []string{first, "$GOST_TEST_CFGDIR"}

	if _, ok := findConfigFile(paths); ok {
		t.Fatal("found a config file in empty directories")
	}

	// A directory named like a config file is not a config file.
	if err := os.Mkdir(filepath.Join(first, "gost.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(second, "gost.yaml")
	if err := os.WriteFile(want, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, ok := findConfigFile(paths); !ok || got != want {
		t.Fatalf("findConfigFile = %q, %v; want %q", got, ok, want)
	}

	// Earlier search paths win.
	want = filepath.Join(first, "gost.yml")
	if err := os.WriteFile(want, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, ok := findConfigFile(paths); !ok || got != want {
		t.Fatalf("findConfigFile = %q, %v; want %q", got, ok, want)
	}
}
