// Package code finds cryptography in source code and config using YAML rules.
package code

import (
	"context"

	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
	"github.com/FrankMwangi8118/pqc-inventory/internal/scanner"
)

// Scanner is a stub until M4.
type Scanner struct{}

// Name implements scanner.Scanner.
func (Scanner) Name() string { return "code" }

// Scan implements scanner.Scanner.
func (Scanner) Scan(context.Context, model.Target) ([]model.Finding, error) {
	return nil, scanner.ErrNotImplemented
}
