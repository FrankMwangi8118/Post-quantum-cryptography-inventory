// Package deps finds cryptography libraries in dependency manifests.
package deps

import (
	"context"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
	"github.com/FrankMwangi8118/pqc-inventory/internal/ruleset"
	"github.com/FrankMwangi8118/pqc-inventory/internal/scanner"
)

const maxFileSize = 2 << 20

// Scanner implements scanner.Scanner.
type Scanner struct{ Rules *ruleset.Set }

// Name implements scanner.Scanner.
func (Scanner) Name() string { return "deps" }

// Scan implements scanner.Scanner.
func (s Scanner) Scan(ctx context.Context, target model.Target) ([]model.Finding, error) {
	var found []model.Finding
	err := scanner.Walk(ctx, target.Value, maxFileSize, func(f scanner.File) error {
		ecosystem, parse := manifest(filepath.Base(f.Path))
		if parse == nil {
			return nil
		}
		data, err := f.Read()
		if err != nil {
			return err
		}
		for _, d := range parse(data) {
			lib, ok := s.Rules.Library(ecosystem, d.name)
			if !ok {
				continue
			}
			info := &model.Library{Ecosystem: ecosystem, Name: d.name, Version: d.version}
			if lib.MLKEM != "" && older(d.version, lib.MLKEM) {
				info.NeedsUpgrade = lib.MLKEM
			}
			found = append(found, model.Finding{
				Source: model.SourceDeps, AssetType: model.AssetLibrary, Library: info,
				Detail: lib.What, TestContext: f.Test,
				Location: model.Location{Asset: f.Asset, Line: d.line},
			})
		}
		return nil
	})
	return found, err
}

// older reports whether version is exact and lower than want. Ranges such as
// "^1.2" say nothing about what's installed, so they're never called old.
func older(version, want string) bool {
	v, ok := numbers(version)
	if !ok {
		return false
	}
	w, _ := numbers(want)
	for i := range max(len(v), len(w)) {
		a, b := 0, 0
		if i < len(v) {
			a = v[i]
		}
		if i < len(w) {
			b = w[i]
		}
		if a != b {
			return a < b
		}
	}
	return false
}

// numbers reads "v1.2.3-suffix" as [1 2 3].
func numbers(version string) ([]int, bool) {
	version, _, _ = strings.Cut(strings.TrimPrefix(version, "v"), "-")
	var ns []int
	for part := range strings.SplitSeq(version, ".") {
		n, err := strconv.Atoi(part)
		if err != nil {
			return ns, len(ns) > 1 // "1.78.Final"
		}
		ns = append(ns, n)
	}
	return ns, true
}
