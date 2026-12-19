// Package files finds certificates, keys and keystores on disk.
//
// Private keys are read only far enough to learn their public half. No error
// or finding from this package may contain file contents (ADR 0003).
package files

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
	"github.com/FrankMwangi8118/pqc-inventory/internal/scanner"
)

// maxFileSize is the largest file that gets read. Keys and certificate
// bundles are far smaller.
const maxFileSize = 10 << 20

// maxErrors keeps a folder full of unreadable files from flooding the output.
const maxErrors = 10

// skipDirs hold other people's code or version-control internals.
var skipDirs = map[string]bool{
	".git": true, ".hg": true, ".svn": true, "node_modules": true, "vendor": true,
}

// Scanner implements scanner.Scanner.
type Scanner struct{}

// Name implements scanner.Scanner.
func (Scanner) Name() string { return "files" }

// Scan walks target, which may be a file or a folder. Files that can't be read
// are reported as errors, and the rest are still scanned.
func (Scanner) Scan(ctx context.Context, target model.Target) ([]model.Finding, error) {
	root, err := filepath.EvalSymlinks(target.Value)
	if err != nil {
		return nil, err
	}
	w := walker{typed: target.Value, root: root, dirs: map[string]dirInfo{}, stores: map[storeKey]*model.Finding{}}

	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if err != nil {
			w.fail(err)
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if p != root && skipDirs[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		w.file(p, d)
		return nil
	})
	if w.failed > maxErrors {
		w.errs = append(w.errs, fmt.Errorf("and %d more files that couldn't be read", w.failed-maxErrors))
	}
	for _, f := range w.stores {
		w.findings = append(w.findings, *f)
	}
	return w.findings, errors.Join(append(w.errs, err)...)
}

type walker struct {
	typed, root string // the target as the user wrote it, and resolved
	dirs        map[string]dirInfo
	stores      map[storeKey]*model.Finding
	findings    []model.Finding
	errs        []error
	failed      int
}

func (w *walker) fail(err error) {
	w.failed++
	if w.failed <= maxErrors {
		w.errs = append(w.errs, err)
	}
}

func (w *walker) file(p string, d fs.DirEntry) {
	if d.Type()&fs.ModeSymlink != 0 {
		dest, err := filepath.EvalSymlinks(p)
		if err != nil {
			return // a dangling link has nothing to scan
		}
		// A link that stays inside the target will be reached by itself.
		if rel, err := filepath.Rel(w.root, dest); err == nil && filepath.IsLocal(rel) {
			return
		}
	}
	info, err := os.Stat(p)
	if err != nil {
		w.fail(err)
		return
	}
	// Opening a pipe or device could block for ever.
	if !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > maxFileSize {
		return
	}
	data, err := readFile(p)
	if err != nil {
		w.fail(err)
		return
	}

	found := parse(data, filepath.Base(p))
	if len(found) == 0 {
		return
	}

	rel, err := filepath.Rel(w.root, p)
	if err != nil {
		w.fail(err)
		return
	}
	asset := filepath.ToSlash(filepath.Join(w.typed, rel))
	// Folders above an absolute target say nothing about what's in it.
	testPath := asset
	if filepath.IsAbs(w.typed) {
		testPath = filepath.ToSlash(rel)
	}

	store := trustStore(asset, found)
	for _, f := range found {
		f.Source = model.SourceFiles
		f.Location.Asset = asset
		f.TestContext = scanner.IsTestPath(testPath)
		if f.PrivateKey != nil {
			dir := w.dir(filepath.Dir(p))
			f.PrivateKey.InRepository = dir.inRepository
			f.PrivateKey.WorldReadable = dir.worldReachable && worldReadable(info.Mode())
		}
		if store != "" && f.Certificate != nil && f.Certificate.CA {
			w.addToStore(store, f)
			continue
		}
		w.findings = append(w.findings, f)
	}
}

func readFile(p string) (data []byte, err error) {
	f, err := os.Open(p) // #nosec G304 G122 -- the user asked for this folder to be scanned
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	// The limit holds even if the file grew after it was checked.
	return io.ReadAll(io.LimitReader(f, maxFileSize))
}

// dirInfo is what a folder says about the files in it.
type dirInfo struct {
	inRepository   bool // it or a parent holds .git
	worldReachable bool // everyone may pass through it and all its parents
}

func (w *walker) dir(dir string) dirInfo {
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	if info, ok := w.dirs[dir]; ok {
		return info
	}
	info := dirInfo{worldReachable: true}
	if parent := filepath.Dir(dir); parent != dir {
		info = w.dir(parent)
	}
	if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
		info.inRepository = true
	}
	if st, err := os.Stat(dir); err != nil || st.Mode().Perm()&0o001 == 0 {
		info.worldReachable = false
	}
	w.dirs[dir] = info
	return info
}

func worldReadable(mode fs.FileMode) bool {
	// Windows reports made-up permission bits.
	return runtime.GOOS != "windows" && mode.Perm()&0o004 != 0
}

// storeKey is one algorithm in one trust store.
type storeKey struct{ store, algorithm string }

// addToStore counts a root certificate instead of listing it.
func (w *walker) addToStore(store string, f model.Finding) {
	if f.AssetType != model.AssetCertificate {
		return // the signature on a root or intermediate in the store
	}
	k := storeKey{store, f.Algorithm.String()}
	group := w.stores[k]
	if group == nil {
		group = &model.Finding{
			Source: model.SourceFiles, AssetType: model.AssetCertificate, Usage: f.Usage,
			Algorithm: f.Algorithm, Location: model.Location{Asset: store},
			Detail: "trusted root certificates", TestContext: f.TestContext,
		}
		w.stores[k] = group
	}
	group.PublicRoots++
}

// systemStores are folders where operating systems keep public roots, one or
// more per file.
var systemStores = []string{
	"/etc/ssl/certs", "/usr/share/ca-certificates", "/etc/ca-certificates",
	"/etc/pki/ca-trust", "/etc/pki/tls/certs",
}

// bundleSize is how many CA certificates in one file make it a trust store.
// Certificate chains have a handful; root bundles have over a hundred.
const bundleSize = 20

// trustStore returns the name of the trust store this file belongs to, or "".
func trustStore(asset string, found []model.Finding) string {
	for _, dir := range systemStores {
		if strings.HasPrefix(asset, dir+"/") {
			return dir
		}
	}
	cas := 0
	for _, f := range found {
		if f.AssetType == model.AssetCertificate && f.Certificate != nil && f.Certificate.CA {
			cas++
		}
	}
	if cas >= bundleSize {
		return asset
	}
	return ""
}
