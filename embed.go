// embed.go — embedded copy of the data/ directory.
//
// The scanner normally reads its data files from disk (./data, or the
// installed /usr/local/share/outage-scanner/data). During an outage the
// data files may not be on disk at all — e.g. a fresh install from a
// release tarball that only shipped the binary — so the data files are
// also compiled into the binary with //go:embed. ensureDataDir()
// materializes them to a cache directory only when no data directory
// exists on disk; it never overwrites a user's existing data directory.
//
// Wiring (in main.go, NOT in this file): after resolveDataDir() in
// main(), call ensureDataDir(dataDir) and use the returned path.
// See the coordinator handoff for the exact one-line snippet.
package main

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

//go:embed data/*
var embeddedData embed.FS

// embeddedDataDir returns the embedded data/ directory as an fs.FS,
// rooted at the data files themselves (so "resolvers.txt", not
// "data/resolvers.txt").
func embeddedDataDir() fs.FS {
	sub, err := fs.Sub(embeddedData, "data")
	if err != nil {
		// "data" is a literal directory in the embed pattern, so this
		// cannot happen in practice; fall back to the whole FS.
		return embeddedData
	}
	return sub
}

// embeddedList returns the names of the embedded data files, sorted.
func embeddedList() []string {
	entries, err := fs.ReadDir(embeddedDataDir(), ".")
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	return names
}

// ensureDataDir returns a usable data directory.
//
//   - If dir already exists on disk, it is returned unchanged — a user's
//     existing data directory is never overwritten or touched.
//   - Otherwise the embedded data files are materialized into a cache
//     directory (os.UserCacheDir()/outage-scanner/data) and that path is
//     returned. If UserCacheDir fails, a fresh temp directory is used
//     instead.
//
// The returned path is only a fallback: callers that already have a
// real data directory keep using it.
func ensureDataDir(dir string) (string, error) {
	if dir != "" {
		if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
			return dir, nil
		}
	}

	// No usable directory on disk: materialize the embedded data.
	dest := ""
	if cache, err := os.UserCacheDir(); err == nil && cache != "" {
		dest = filepath.Join(cache, "outage-scanner", "data")
	} else {
		tmp, err := os.MkdirTemp("", "outage-scanner-data-")
		if err != nil {
			return "", fmt.Errorf("cannot create a data cache directory: %w", err)
		}
		dest = tmp
	}

	if err := os.MkdirAll(dest, 0o755); err != nil {
		return "", fmt.Errorf("cannot create %s: %w", dest, err)
	}
	if err := materializeEmbeddedData(dest); err != nil {
		return "", err
	}
	return dest, nil
}

// materializeEmbeddedData copies every embedded data file into dest.
// Files already present in dest are overwritten with the embedded
// copy — dest is our own cache directory, never a user's data dir
// (ensureDataDir only calls this for a cache/temp path).
func materializeEmbeddedData(dest string) error {
	dataFS := embeddedDataDir()
	return fs.WalkDir(dataFS, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		target := filepath.Join(dest, path)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		contents, err := fs.ReadFile(dataFS, path)
		if err != nil {
			return fmt.Errorf("read embedded %s: %w", path, err)
		}
		if err := os.WriteFile(target, contents, 0o644); err != nil {
			return fmt.Errorf("write %s: %w", target, err)
		}
		return nil
	})
}
