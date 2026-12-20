package main

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FrankMwangi8118/pqc-inventory/internal/classify"
	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
	"github.com/FrankMwangi8118/pqc-inventory/internal/score"
)

func run(t *testing.T, args ...string) (string, error) {
	t.Helper()
	code := exitOK
	root := newRootCmd(&code)
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(args)
	err := root.ExecuteContext(t.Context())
	return out.String(), err
}

func TestScanHelpListsEveryFlag(t *testing.T) {
	out, err := run(t, "scan", "--help")
	if err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{
		"--code", "--files", "--tls", "--ssh", "--context", "--rules",
		"--out", "--format", "--fail-on", "--concurrency", "--rate", "--timeout",
	} {
		if !strings.Contains(out, flag+" ") {
			t.Errorf("help does not list %s", flag)
		}
	}
}

func TestVersion(t *testing.T) {
	out, err := run(t, "version")
	if err != nil || !strings.HasPrefix(out, "pqc-inventory dev go") {
		t.Errorf("got %q, %v", out, err)
	}
}

func TestScanRejectsBadUsage(t *testing.T) {
	tests := map[string]struct {
		args []string
		want string
	}{
		"no targets":       {nil, "nothing to scan"},
		"empty target":     {[]string{"--tls", ""}, "target is empty"},
		"stray argument":   {[]string{"--files", "a", "b"}, "repeat the flag"},
		"unknown format":   {[]string{"--code", ".", "--format", "pdf"}, "unknown --format"},
		"unknown level":    {[]string{"--code", ".", "--fail-on", "severe"}, "--fail-on"},
		"address range":    {[]string{"--tls", "10.0.0.0/8"}, "isn't a single host"},
		"zero concurrency": {[]string{"--tls", "h", "--concurrency", "0"}, "greater than zero"},
		"zero rate":        {[]string{"--tls", "h", "--rate", "0"}, "greater than zero"},
		"NaN rate":         {[]string{"--tls", "h", "--rate", "NaN"}, "greater than zero"},
		"zero timeout":     {[]string{"--tls", "h", "--timeout", "0s"}, "greater than zero"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := run(t, append([]string{"scan"}, tt.args...)...)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("got error %v, want one containing %q", err, tt.want)
			}
		})
	}
}

// A scan that couldn't reach something must fail, not look clean.
func TestIncompleteScanIsAnError(t *testing.T) {
	out, err := run(t, "scan", "--files", "../../testdata/certs", "--ssh", "127.0.0.1:1")
	if err == nil || !strings.Contains(err.Error(), "scan incomplete") || !strings.Contains(err.Error(), "127.0.0.1:1") {
		t.Errorf("got %v", err)
	}
	if !strings.Contains(out, "RSA-1024") {
		t.Error("findings from the part that worked are missing")
	}
}

func TestJobsSelectsScanners(t *testing.T) {
	names := func(o scanOptions) []string {
		var ns []string
		o.concurrency, o.rate = 1, 1
		jobs, err := o.jobs(nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, j := range jobs {
			ns = append(ns, j.Scanner.Name())
		}
		return ns
	}
	if got := names(scanOptions{code: []string{"."}}); !slices.Equal(got, []string{"code", "deps"}) {
		t.Errorf("--code selected %v", got)
	}
	all := scanOptions{code: []string{"."}, files: []string{"."}, tls: []string{"h"}, ssh: []string{"h"}}
	if got := names(all); !slices.Equal(got, []string{"code", "deps", "files", "tls", "ssh"}) {
		t.Errorf("all flags selected %v", got)
	}
}

func TestReached(t *testing.T) {
	fs := []model.Finding{{Risk: model.RiskLow}, {Risk: model.RiskHigh}}
	for threshold, want := range map[model.Risk]bool{
		model.RiskUnscored: false, // flag not given
		model.RiskMedium:   true,
		model.RiskHigh:     true,
		model.RiskCritical: false,
	} {
		if got := reached(fs, threshold); got != want {
			t.Errorf("reached(%v) = %v, want %v", threshold, got, want)
		}
	}
}

func TestAssessAndSummary(t *testing.T) {
	sc, err := score.Parse([]byte("systems: [{ owner: web, match: { host: 'web.*' }, data_shelf_life_years: 7, exposure: internet }, { match: { host: gone } }]"))
	if err != nil {
		t.Fatal(err)
	}
	rc4, _ := classify.Identify(classify.Ref{Name: "RC4"})
	x25519, _ := classify.Identify(classify.Ref{Name: "X25519"})
	at := model.Location{Asset: "web.example.com:443"}

	got, unmatched := assess([]model.Finding{
		{Source: model.SourceTLS, Algorithm: rc4, Location: at},
		{Source: model.SourceTLS, Algorithm: x25519, Location: at},
	}, sc, time.Now())
	if got[0].Risk != model.RiskCritical || got[1].Risk != model.RiskHigh || got[1].Owner != "web" {
		t.Errorf("got %+v", got)
	}
	if len(unmatched) != 1 {
		t.Errorf("unmatched %v", unmatched)
	}

	var out bytes.Buffer
	if err := printSummary(&out, got, sc); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"2 findings, 1 critical, 1 high\n", "years_to_crqc: 10 (assumed)"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("summary lacks %q:\n%s", want, out.String())
		}
	}
}

func TestBadContextFailsBeforeScanning(t *testing.T) {
	_, err := run(t, "scan", "--code", ".", "--context", "no-such-file.yaml")
	if err == nil || !strings.Contains(err.Error(), "read context") {
		t.Errorf("got %v", err)
	}
}

func TestScanFilesEndToEnd(t *testing.T) {
	code := exitOK
	root := newRootCmd(&code)
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetArgs([]string{"scan", "--files", "../../testdata/certs", "--fail-on", "medium"})
	if err := root.ExecuteContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	if code != exitThreshold {
		t.Errorf("exit code %d, want %d", code, exitThreshold)
	}
	if !strings.Contains(out.String(), "RSA-1024") || !strings.Contains(out.String(), "scored with:") {
		t.Errorf("unexpected output:\n%s", out.String())
	}
}
