// Package files finds certificates, keys and keystores on disk.
//
// Private keys are read only far enough to learn their public half. No error
// or finding from this package may contain file contents (ADR 0003).
package files

import (
	"context"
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

// Scanner implements scanner.Scanner.
type Scanner struct{}

// Name implements scanner.Scanner.
func (Scanner) Name() string { return "files" }

// Scan walks target, which may be a file or a folder. Files that can't be read
// are reported as errors, and the rest are still scanned.
func (Scanner) Scan(ctx context.Context, target model.Target) ([]model.Finding, error) {
	c := collector{dirs: map[string]dirInfo{}, stores: map[storeKey]*model.Finding{}}
	err := scanner.Walk(ctx, target.Value, maxFileSize, c.file)
	for _, f := range c.stores {
		c.findings = append(c.findings, *f)
	}
	return c.findings, err
}

type collector struct {
	dirs     map[string]dirInfo
	stores   map[storeKey]*model.Finding
	findings []model.Finding
}

func (c *collector) file(file scanner.File) error {
	data, err := file.Read()
	if err != nil {
		return err
	}
	found := parse(data, filepath.Base(file.Path))
	if len(found) == 0 {
		return nil
	}
	store := trustStore(file.Asset, found)
	for _, f := range found {
		f.Source = model.SourceFiles
		f.Location.Asset = file.Asset
		f.TestContext = file.Test
		if f.PrivateKey != nil {
			dir := c.dir(filepath.Dir(file.Path))
			f.PrivateKey.InRepository = dir.inRepository
			f.PrivateKey.WorldReadable = dir.worldReachable && worldReadable(file.Info.Mode())
		}
		if store != "" && f.Certificate != nil && f.Certificate.CA {
			c.addToStore(store, f)
			continue
		}
		c.findings = append(c.findings, f)
	}
	return nil
}

// dirInfo is what a folder says about the files in it.
type dirInfo struct {
	inRepository   bool // it or a parent holds .git
	worldReachable bool // everyone may pass through it and all its parents
}

func (c *collector) dir(dir string) dirInfo {
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	if info, ok := c.dirs[dir]; ok {
		return info
	}
	info := dirInfo{worldReachable: true}
	if parent := filepath.Dir(dir); parent != dir {
		info = c.dir(parent)
	}
	if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
		info.inRepository = true
	}
	if st, err := os.Stat(dir); err != nil || st.Mode().Perm()&0o001 == 0 {
		info.worldReachable = false
	}
	c.dirs[dir] = info
	return info
}

func worldReadable(mode fs.FileMode) bool {
	// Windows reports made-up permission bits.
	return runtime.GOOS != "windows" && mode.Perm()&0o004 != 0
}

// storeKey is one algorithm in one trust store.
type storeKey struct{ store, algorithm string }

// addToStore counts a root certificate instead of listing it.
func (c *collector) addToStore(store string, f model.Finding) {
	if f.AssetType != model.AssetCertificate {
		return // the signature on a root or intermediate in the store
	}
	k := storeKey{store, f.Algorithm.String()}
	group := c.stores[k]
	if group == nil {
		group = &model.Finding{
			Source: model.SourceFiles, AssetType: model.AssetCertificate, Usage: f.Usage,
			Algorithm: f.Algorithm, Location: model.Location{Asset: store},
			Detail: "trusted root certificates", TestContext: f.TestContext,
		}
		c.stores[k] = group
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
