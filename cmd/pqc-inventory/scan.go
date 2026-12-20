package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/FrankMwangi8118/pqc-inventory/internal/classify"
	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
	"github.com/FrankMwangi8118/pqc-inventory/internal/report"
	"github.com/FrankMwangi8118/pqc-inventory/internal/ruleset"
	"github.com/FrankMwangi8118/pqc-inventory/internal/scanner"
	"github.com/FrankMwangi8118/pqc-inventory/internal/scanner/code"
	"github.com/FrankMwangi8118/pqc-inventory/internal/scanner/deps"
	"github.com/FrankMwangi8118/pqc-inventory/internal/scanner/files"
	"github.com/FrankMwangi8118/pqc-inventory/internal/scanner/ssh"
	"github.com/FrankMwangi8118/pqc-inventory/internal/scanner/tls"
	"github.com/FrankMwangi8118/pqc-inventory/internal/score"
	"github.com/FrankMwangi8118/pqc-inventory/rules"
)

var allFormats = []string{"cbom", "html", "csv"}

type scanOptions struct {
	code, files, tls, ssh []string

	contextFile string
	rulesDir    string

	out     string
	formats []string
	open    bool
	failOn  string

	concurrency int
	rate        float64
	timeout     time.Duration
}

func newScanCmd(exitCode *int) *cobra.Command {
	var o scanOptions
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Scan code, files, TLS and SSH endpoints for cryptography",
		Long: `Scan the given targets and write a CycloneDX 1.6 CBOM, an HTML report and a CSV.

The HTML report opens in your browser when you run this from a terminal. Use
--open=false to stop that. It never opens in CI.

Only targets listed here are scanned. Network probes never authenticate.
Repeat a flag to give it several targets.

Exit codes: 0 done, 1 a finding reached --fail-on, 2 the scan failed or was incomplete.`,
		Example: `  pqc-inventory scan --code ./services --files /etc/ssl --files /etc/nginx \
    --tls @endpoints.txt --ssh @hosts.txt --context context.yaml --out ./pqc-report`,
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) > 0 {
				return fmt.Errorf("unexpected argument %q: repeat the flag for each target, e.g. --files a --files b", args[0])
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			threshold, err := o.validate()
			if err != nil {
				return err
			}
			// Read these first: a typo in them should fail before a long scan.
			sc, err := loadContext(o.contextFile)
			if err != nil {
				return err
			}
			rs, err := loadRules(o.rulesDir)
			if err != nil {
				return err
			}
			jobs, err := o.jobs(rs)
			if err != nil {
				return err
			}
			findings, scanErr := scanner.Run(cmd.Context(), jobs)
			now := time.Now()
			findings, unmatched := assess(findings, sc, now)
			if err := report.Table(cmd.OutOrStdout(), findings); err != nil {
				return err
			}
			if err := printSummary(cmd.OutOrStdout(), findings, sc); err != nil {
				return err
			}
			// Written even when the scan is incomplete: the reports say so.
			result := report.Scan{Findings: findings, Settings: sc.Settings(), Targets: o.targets(), Time: now, Version: version}
			if scanErr != nil {
				result.Problem = scanErr.Error()
			}
			if err := o.writeReports(cmd, result); err != nil {
				return err
			}
			if scanErr != nil {
				return fmt.Errorf("scan incomplete:\n%w", scanErr)
			}
			for _, system := range unmatched {
				cmd.PrintErrf("warning: %s in %s matched nothing\n", system, o.contextFile)
			}
			if reached(findings, threshold) {
				*exitCode = exitThreshold
			}
			return nil
		},
	}

	f := cmd.Flags()
	// StringArray, not StringSlice: a path may contain a comma.
	f.StringArrayVar(&o.code, "code", nil, "source `path` to scan for crypto calls and libraries (repeatable)")
	f.StringArrayVar(&o.files, "files", nil, "`path` to scan for certificates, keys and keystores (repeatable)")
	f.StringArrayVar(&o.tls, "tls", nil, "TLS `host[:port]`, or @file with one per line (repeatable)")
	f.StringArrayVar(&o.ssh, "ssh", nil, "SSH `host[:port]`, or @file with one per line (repeatable)")
	f.StringVar(&o.contextFile, "context", "", "YAML `file` with owners, shelf life and exposure")
	f.StringVar(&o.rulesDir, "rules", "", "`directory` of code rules added to the built-in ones, replacing any with the same id")
	f.StringVar(&o.out, "out", "pqc-report", "`directory` to write reports to")
	f.StringSliceVar(&o.formats, "format", allFormats, "reports to write: cbom, html, csv")
	f.BoolVar(&o.open, "open", true, "open the HTML report in a browser, when run from a terminal on a desktop")
	f.StringVar(&o.failOn, "fail-on", "", "exit 1 if a finding is at or above this `level`: critical, high, medium, low")
	f.IntVar(&o.concurrency, "concurrency", 16, "most network probes in flight at once")
	f.Float64Var(&o.rate, "rate", 20, "most new network probes per second")
	f.DurationVar(&o.timeout, "timeout", 5*time.Second, "time limit for each network probe")
	return cmd
}

// validate checks the options and returns the --fail-on level, or
// RiskUnscored when the flag wasn't given.
func (o scanOptions) validate() (model.Risk, error) {
	targets := slices.Concat(o.code, o.files, o.tls, o.ssh)
	if o.out == "" {
		return 0, errors.New("--out needs a directory")
	}
	if len(targets) == 0 {
		return 0, errors.New("nothing to scan: give at least one of --code, --files, --tls or --ssh")
	}
	if slices.ContainsFunc(targets, func(t string) bool { return strings.TrimSpace(t) == "" }) {
		return 0, errors.New("a target is empty")
	}
	if len(o.formats) == 0 {
		return 0, errors.New("--format needs at least one of cbom, html, csv")
	}
	for _, format := range o.formats {
		if !slices.Contains(allFormats, format) {
			return 0, fmt.Errorf("unknown --format %q: want cbom, html or csv", format)
		}
	}
	// These are safety limits, so "0 means unlimited" is not offered.
	if o.concurrency < 1 || !(o.rate > 0) || o.timeout <= 0 {
		return 0, errors.New("--concurrency, --rate and --timeout must be greater than zero")
	}
	if o.failOn == "" {
		return model.RiskUnscored, nil
	}
	threshold, err := model.ParseThreshold(o.failOn)
	if err != nil {
		return 0, fmt.Errorf("--fail-on: %w", err)
	}
	return threshold, nil
}

// jobs selects the scanners that have targets. Dependency manifests live next
// to the code, so --code feeds both scanners.
func (o scanOptions) jobs(rs *ruleset.Set) ([]scanner.Job, error) {
	var jobs []scanner.Job
	add := func(s scanner.Scanner, values []string, parallel int) {
		if len(values) == 0 {
			return
		}
		job := scanner.Job{Scanner: s, Parallel: parallel}
		for _, v := range values {
			job.Targets = append(job.Targets, model.Target{Value: v})
		}
		jobs = append(jobs, job)
	}
	add(code.Scanner{Rules: rs}, o.code, 1)
	add(deps.Scanner{Rules: rs}, o.code, 1)
	add(files.Scanner{}, o.files, 1)

	tlsHosts, err := scanner.Endpoints(o.tls, 443)
	if err != nil {
		return nil, fmt.Errorf("--tls: %w", err)
	}
	sshHosts, err := scanner.Endpoints(o.ssh, 22)
	if err != nil {
		return nil, fmt.Errorf("--ssh: %w", err)
	}
	network := scanner.NewNetwork(o.concurrency, o.rate, o.timeout)
	add(tls.Scanner{Network: network, Now: time.Now}, tlsHosts, o.concurrency)
	add(ssh.Scanner{Network: network, Version: version}, sshHosts, o.concurrency)
	return jobs, nil
}

// loadRules reads the built-in rules, and the user's on top of them.
func loadRules(dir string) (*ruleset.Set, error) {
	if dir == "" {
		return ruleset.Load(rules.FS)
	}
	rs, err := ruleset.Load(rules.FS, os.DirFS(dir))
	if err != nil {
		return nil, fmt.Errorf("--rules %s: %w", dir, err)
	}
	return rs, nil
}

func loadContext(path string) (*score.Context, error) {
	if path == "" {
		return score.Default(), nil
	}
	return score.Load(path)
}

// assess classifies and scores what the collectors found. It also returns the
// context entries that matched nothing, which usually means a wrong pattern.
func assess(findings []model.Finding, sc *score.Context, now time.Time) ([]model.Finding, []string) {
	classified := make([]model.Finding, len(findings))
	for i, f := range findings {
		classified[i] = classify.Classify(f)
	}
	return sc.Apply(classified, now)
}

func printSummary(w io.Writer, findings []model.Finding, sc *score.Context) error {
	counts := map[model.Risk]int{}
	for _, f := range findings {
		counts[f.Risk]++
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d findings", len(findings))
	for r := model.RiskCritical; r >= model.RiskInfo; r-- {
		if counts[r] > 0 {
			fmt.Fprintf(&b, ", %d %s", counts[r], r)
		}
	}
	b.WriteString("\nscored with:\n")
	for _, s := range sc.Settings() {
		note := ""
		if s.Assumed {
			note = " (assumed)"
		}
		fmt.Fprintf(&b, "  %s: %s%s\n", s.Name, s.Value, note)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func reached(findings []model.Finding, threshold model.Risk) bool {
	if threshold == model.RiskUnscored {
		return false
	}
	return slices.ContainsFunc(findings, func(f model.Finding) bool { return f.Risk >= threshold })
}
