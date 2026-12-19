// Package ssh reads the algorithms an SSH server offers in its KEXINIT.
package ssh

import (
	"context"

	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
	"github.com/FrankMwangi8118/pqc-inventory/internal/scanner"
)

// Scanner is a stub until M6.
type Scanner struct{}

// Name implements scanner.Scanner.
func (Scanner) Name() string { return "ssh" }

// Scan implements scanner.Scanner.
func (Scanner) Scan(context.Context, model.Target) ([]model.Finding, error) {
	return nil, scanner.ErrNotImplemented
}
