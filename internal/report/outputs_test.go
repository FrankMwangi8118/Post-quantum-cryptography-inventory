package report_test

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"

	"github.com/FrankMwangi8118/pqc-inventory/internal/report"
	"github.com/FrankMwangi8118/pqc-inventory/internal/report/reporttest"
)

func TestHTML(t *testing.T) {
	s := reporttest.Scan(t)
	var out bytes.Buffer
	if err := report.HTML(&out, s); err != nil {
		t.Fatal(err)
	}
	reporttest.Golden(t, "report.html", out.Bytes())

	page := out.String()
	if n := strings.Count(page, "<script"); n != 1 {
		t.Errorf("%d script elements: a file name got through unescaped", n)
	}
	for _, bad := range []string{"http://", "https://", "src=", "@import", "url(", "\x1b", "ZgotmplZ"} {
		if strings.Contains(page, bad) {
			t.Errorf("the page contains %q", bad)
		}
	}
	if strings.Contains(page, "incomplete") {
		t.Error("a complete scan is called incomplete")
	}
}

func TestHTMLSaysWhenIncomplete(t *testing.T) {
	var out bytes.Buffer
	if err := report.HTML(&out, report.Scan{Problem: "tls h:443: <refused>"}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"This scan is incomplete", "h:443: &lt;refused&gt;", "in the part that could be scanned"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the page lacks %q", want)
		}
	}
}

func TestCSV(t *testing.T) {
	s := reporttest.Scan(t)
	var out bytes.Buffer
	if err := report.CSV(&out, s); err != nil {
		t.Fatal(err)
	}
	reporttest.Golden(t, "findings.csv", out.Bytes())

	rows, err := csv.NewReader(&out).ReadAll()
	if err != nil || len(rows) != len(s.Findings)+1 {
		t.Fatalf("%d rows, %v", len(rows), err)
	}
	for _, row := range rows {
		for _, cell := range row {
			if cell != "" && strings.ContainsAny(cell[:1], "=+-@") {
				t.Errorf("a spreadsheet would run %q", cell)
			}
		}
	}
}
