package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"

	"github.com/spf13/cobra"

	"github.com/FrankMwangi8118/pqc-inventory/internal/cbom"
	"github.com/FrankMwangi8118/pqc-inventory/internal/report"
)

// outputs is in the order the files are listed.
var outputs = []struct {
	format, file, what string
	write              func(io.Writer, report.Scan) error
}{
	{"html", "report.html", "report to read in a browser", report.HTML},
	{"csv", "findings.csv", "spreadsheet", report.CSV},
	{"cbom", "cbom.json", "CycloneDX 1.6 CBOM for other tools", cbom.Write},
}

// targets lists what was scanned, as it was given.
func (o scanOptions) targets() []string {
	var out []string
	for _, t := range []struct {
		flag   string
		values []string
	}{{"--code", o.code}, {"--files", o.files}, {"--tls", o.tls}, {"--ssh", o.ssh}} {
		for _, v := range t.values {
			out = append(out, t.flag+" "+v)
		}
	}
	return out
}

func (o scanOptions) writeReports(cmd *cobra.Command, s report.Scan) error {
	// The inventory is a map of what's weak, so only this user can read it.
	if err := os.MkdirAll(o.out, 0o700); err != nil {
		return fmt.Errorf("--out: %w", err)
	}
	list := "\nreports:\n"
	for _, out := range outputs {
		if !slices.Contains(o.formats, out.format) {
			continue
		}
		path := filepath.Join(o.out, out.file)
		if err := writeFile(path, func(w io.Writer) error { return out.write(w, s) }); err != nil {
			return fmt.Errorf("write %s: %w", path, err)
		}
		list += fmt.Sprintf("  %s  (%s)\n", path, out.what)
	}
	if _, err := io.WriteString(cmd.OutOrStdout(), list); err != nil {
		return err
	}
	if o.open && slices.Contains(o.formats, "html") && onDesktop(cmd.OutOrStdout()) {
		path := filepath.Join(o.out, "report.html")
		if err := openBrowser(path); err != nil {
			cmd.PrintErrf("warning: couldn't open %s: %v\n", path, err)
		}
	}
	return nil
}

// writeFile replaces path only once the new content is complete.
func writeFile(path string, write func(io.Writer) error) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*") // mode 0600
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // does nothing once renamed
	if err := write(tmp); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// onDesktop says whether somebody is sitting in front of this: output goes to a
// terminal, on a computer with a screen, and it isn't CI or a remote login.
func onDesktop(out io.Writer) bool {
	f, ok := out.(*os.File)
	if !ok || os.Getenv("CI") != "" || os.Getenv("SSH_CONNECTION") != "" {
		return false
	}
	if runtime.GOOS != "darwin" && runtime.GOOS != "windows" && os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return false
	}
	info, err := f.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	null, err := os.Stat(os.DevNull) // also a character device
	return err != nil || !os.SameFile(info, null)
}

func openBrowser(path string) error {
	path, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	name, args := "xdg-open", []string{path}
	switch runtime.GOOS {
	case "darwin":
		name = "open"
	case "windows":
		name, args = "rundll32", []string{"url.dll,FileProtocolHandler", path}
	}
	// The browser outlives the scan, so it isn't tied to the scan's context.
	browser := exec.CommandContext(context.Background(), name, args...) // #nosec G204 -- fixed programs, and our own file
	if err := browser.Start(); err != nil {
		return err
	}
	return browser.Process.Release()
}
