package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestEmbedList checks that the data files are actually embedded in
// the binary: every file the scanner needs must show up in
// embeddedList().
func TestEmbedList(t *testing.T) {
	names := embeddedList()
	if len(names) == 0 {
		t.Fatal("embeddedList() returned nothing — is data/ embedded?")
	}
	want := []string{
		"iran-ranges.txt",
		"foreign-ranges.txt",
		"resolvers.txt",
		"resolvers-private.txt",
		"sni-candidates.txt",
		"cdn-ranges.txt",
		"exclude.txt",
		"ipv6-targets.txt",
	}
	for _, w := range want {
		if !slices.Contains(names, w) {
			t.Errorf("embeddedList() = %v, missing %q", names, w)
		}
	}
}

// TestEmbedEnsureExistingDir verifies ensureDataDir returns an
// existing directory unchanged and does not touch its contents.
func TestEmbedEnsureExistingDir(t *testing.T) {
	dir := t.TempDir()
	sentinel := filepath.Join(dir, "keep-me.txt")
	if err := os.WriteFile(sentinel, []byte("user data"), 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := ensureDataDir(dir)
	if err != nil {
		t.Fatalf("ensureDataDir(existing dir) returned error: %v", err)
	}
	if got != dir {
		t.Errorf("ensureDataDir(%q) = %q, want it returned unchanged", dir, got)
	}
	// The user's files must be untouched.
	if got, err := os.ReadFile(sentinel); err != nil || string(got) != "user data" {
		t.Errorf("existing data dir was modified: content=%q err=%v", got, err)
	}
	// And nothing embedded was copied into it.
	if _, err := os.Stat(filepath.Join(dir, "resolvers.txt")); !os.IsNotExist(err) {
		t.Error("ensureDataDir wrote embedded files into the user's existing dir")
	}
}

// TestEmbedEnsureMaterializes verifies ensureDataDir materializes the
// embedded data when the given directory does not exist, and that the
// materialized resolvers.txt is non-empty.
func TestEmbedEnsureMaterializes(t *testing.T) {
	// Point the cache at a fresh temp dir so the test is hermetic and
	// does not depend on (or pollute) the real user cache.
	cache := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cache)

	missing := filepath.Join(t.TempDir(), "does-not-exist", "data")
	got, err := ensureDataDir(missing)
	if err != nil {
		t.Fatalf("ensureDataDir(missing dir) returned error: %v", err)
	}
	if got == missing {
		t.Errorf("ensureDataDir returned the missing dir itself: %q", got)
	}
	if _, err := os.Stat(got); err != nil {
		t.Fatalf("materialized dir %q does not exist: %v", got, err)
	}

	// The materialized dir must contain the embedded files.
	for _, name := range []string{"iran-ranges.txt", "resolvers.txt", "sni-candidates.txt"} {
		if _, err := os.Stat(filepath.Join(got, name)); err != nil {
			t.Errorf("materialized dir %q is missing %s: %v", got, name, err)
		}
	}

	resolvers, err := os.ReadFile(filepath.Join(got, "resolvers.txt"))
	if err != nil {
		t.Fatalf("cannot read materialized resolvers.txt: %v", err)
	}
	if len(strings.TrimSpace(string(resolvers))) == 0 {
		t.Error("materialized resolvers.txt is empty")
	}

	// A second call must return the same cache dir (idempotent).
	got2, err := ensureDataDir(missing)
	if err != nil {
		t.Fatalf("second ensureDataDir call returned error: %v", err)
	}
	if got2 != got {
		t.Errorf("second ensureDataDir = %q, want the same cache dir %q", got2, got)
	}
}
