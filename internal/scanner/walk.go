package scanner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// maxErrors keeps a folder full of unreadable files from flooding the output.
const maxErrors = 10

// skipDirs hold other people's code or version-control internals.
var skipDirs = map[string]bool{
	".git": true, ".hg": true, ".svn": true, "node_modules": true, "vendor": true,
	".venv": true, "venv": true, "site-packages": true, "__pycache__": true,
}

// buildDirs hold copies of files that are also in the source, when the folder
// they're in has one of these build files.
var buildDirs = map[string][]string{
	"target": {"pom.xml", "Cargo.toml"},
	"build":  {"build.gradle", "build.gradle.kts"},
}

func skipDir(path string) bool {
	name := filepath.Base(path)
	if skipDirs[name] {
		return true
	}
	for _, file := range buildDirs[name] {
		if _, err := os.Stat(filepath.Join(filepath.Dir(path), file)); err == nil {
			return true
		}
	}
	return false
}

// File is a regular file met by Walk.
type File struct {
	Path  string // where to open it
	Asset string // the target as typed plus the path inside it, with slashes
	Info  fs.FileInfo
	Test  bool // it looks like test code or a fixture
	limit int64
}

// Read returns the contents.
func (f File) Read() (data []byte, err error) {
	h, err := os.Open(f.Path) // #nosec G304 -- the user asked for this folder to be scanned
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, h.Close()) }()
	// The limit holds even if the file grew after it was checked.
	return io.ReadAll(io.LimitReader(h, f.limit))
}

// Walk calls visit for every regular, non-empty file of at most maxSize bytes
// under target, which may itself be a file. Files it can't reach and errors
// from visit are collected and returned at the end; only cancellation stops
// the walk.
//
// Links to files are followed if they lead out of the target, because inside
// it the file is met anyway. Links to folders aren't followed.
func Walk(ctx context.Context, target string, maxSize int64, visit func(File) error) error {
	root, err := filepath.EvalSymlinks(target)
	if err != nil {
		return err
	}
	var errs []error
	failed := 0
	fail := func(err error) {
		failed++
		if failed <= maxErrors {
			errs = append(errs, err)
		}
	}

	walkErr := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if err != nil {
			fail(err)
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if p != root && skipDir(p) {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			dest, err := filepath.EvalSymlinks(p)
			if err != nil {
				return nil // a dangling link has nothing to scan
			}
			if rel, err := filepath.Rel(root, dest); err == nil && filepath.IsLocal(rel) {
				return nil
			}
		}
		info, err := os.Stat(p)
		if err != nil {
			fail(err)
			return nil
		}
		// Opening a pipe or device could block for ever.
		if !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > maxSize {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			fail(err)
			return nil
		}
		f := File{Path: p, Asset: filepath.ToSlash(filepath.Join(target, rel)), Info: info, limit: maxSize}
		f.Test = IsTestPath(f.Asset)
		if filepath.IsAbs(target) {
			// Folders above an absolute target say nothing about what's in it.
			f.Test = IsTestPath(filepath.ToSlash(rel))
		}
		if err := visit(f); err != nil {
			fail(err)
		}
		return nil
	})
	if hidden := failed - maxErrors; hidden > 0 {
		errs = append(errs, fmt.Errorf("and %d more files that couldn't be read", hidden))
	}
	return errors.Join(append(errs, walkErr)...)
}

// LineAt returns the 1-based line number of offset in data.
func LineAt(data []byte, offset int) int {
	return 1 + bytes.Count(data[:offset], []byte("\n"))
}
