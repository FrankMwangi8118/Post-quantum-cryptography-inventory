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
	// Parallel is how many targets to scan at once. 0 means one.
	Parallel int
}

// Run runs every job concurrently under one context. One target failing doesn't stop the rest: Run
// returns everything that was found, sorted and with IDs set, along with the
// joined errors.
func Run(ctx context.Context, jobs []Job) ([]model.Finding, error) {
	// Results are kept by position, so errors come out in the order given.
	type result struct {
		findings []model.Finding
		err      error
	}
	results := make([][]result, len(jobs))

	var wg sync.WaitGroup
	for i, job := range jobs {
		results[i] = make([]result, len(job.Targets))
		next := make(chan int)
		wg.Go(func() {
			defer close(next)
			for t := range job.Targets {
				next <- t
			}
		})
		for range max(1, job.Parallel) {
			wg.Go(func() {
				for t := range next {
					r := &results[i][t]
					if r.err = ctx.Err(); r.err == nil {
						r.findings, r.err = job.Scanner.Scan(ctx, job.Targets[t])
					}
				}
			})
		}
	}
	wg.Wait()

	var findings []model.Finding
	var errs []error
	for i, job := range jobs {
		for t, r := range results[i] {
			findings = append(findings, r.findings...)
			if r.err != nil {
				errs = append(errs, fmt.Errorf("%s %s: %w", job.Scanner.Name(), job.Targets[t].Value, r.err))
			}
		}
	}
	for i := range findings {
		findings[i].ID = findings[i].StableID()
	}
	model.SortFindings(findings)
	return findings, errors.Join(errs...)
}
