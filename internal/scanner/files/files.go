// Package files finds certificates, keys and keystores on disk.
package files

import (
	"context"

	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
	"github.com/FrankMwangi8118/pqc-inventory/internal/scanner"
)

// Scanner is a stub until M3.
type Scanner struct{}

// Name implements scanner.Scanner.
func (Scanner) Name() string { return "files" }

// Scan implements scanner.Scanner.
func (Scanner) Scan(context.Context, model.Target) ([]model.Finding, error) {
	return nil, scanner.ErrNotImplemented
}
