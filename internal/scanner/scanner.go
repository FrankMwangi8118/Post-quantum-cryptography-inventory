// Package scanner defines the interface every collector implements and runs
// the selected ones concurrently.
package scanner

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
)

// ErrNotImplemented is returned by collectors that are planned but not built.
// It is an error, not an empty result, so a scan can never look clean because
// nothing ran.
var ErrNotImplemented = errors.New("not implemented yet")

// Scanner is one collector.
type Scanner interface {
	Name() string
	Scan(ctx context.Context, target model.Target) ([]model.Finding, error)
}

// Job is one scanner and the targets the user gave it.
type Job struct {
	Scanner Scanner
	Targets []model.Target
}

// Run runs every job concurrently under one context; each job works through
// its own targets in order. One target failing doesn't stop the rest: Run
// returns everything that was found, sorted and with IDs set, along with the
// joined errors.
func Run(ctx context.Context, jobs []Job) ([]model.Finding, error) {
	type result struct {
		findings []model.Finding
		errs     []error
	}
	results := make([]result, len(jobs))

	var wg sync.WaitGroup
	for i, job := range jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := &results[i]
			for _, target := range job.Targets {
				if err := ctx.Err(); err != nil {
					r.errs = append(r.errs, fmt.Errorf("%s: %w", job.Scanner.Name(), err))
					return
				}
				found, err := job.Scanner.Scan(ctx, target)
				r.findings = append(r.findings, found...)
				if err != nil {
					r.errs = append(r.errs, fmt.Errorf("%s %s: %w", job.Scanner.Name(), target.Value, err))
				}
			}
		}()
	}
	wg.Wait()

	var findings []model.Finding
	var errs []error
	for _, r := range results {
		findings = append(findings, r.findings...)
		errs = append(errs, r.errs...)
	}
	for i := range findings {
		findings[i].ID = findings[i].StableID()
	}
	model.SortFindings(findings)
	return findings, errors.Join(errs...)
}
