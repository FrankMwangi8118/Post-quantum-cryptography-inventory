// Package tls probes TLS endpoints for versions, groups, certificates and ciphers.
package tls

import (
	"context"

	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
	"github.com/FrankMwangi8118/pqc-inventory/internal/scanner"
)

// Scanner is a stub until M5.
type Scanner struct{}

// Name implements scanner.Scanner.
func (Scanner) Name() string { return "tls" }

// Scan implements scanner.Scanner.
func (Scanner) Scan(context.Context, model.Target) ([]model.Finding, error) {
	return nil, scanner.ErrNotImplemented
}
