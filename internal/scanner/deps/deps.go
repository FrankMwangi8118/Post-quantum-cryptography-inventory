// Package deps finds cryptography libraries in dependency manifests.
package deps

import (
	"context"

	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
	"github.com/FrankMwangi8118/pqc-inventory/internal/scanner"
)

// Scanner is a stub until M4.
type Scanner struct{}

// Name implements scanner.Scanner.
func (Scanner) Name() string { return "deps" }

// Scan implements scanner.Scanner.
func (Scanner) Scan(context.Context, model.Target) ([]model.Finding, error) {
	return nil, scanner.ErrNotImplemented
}
