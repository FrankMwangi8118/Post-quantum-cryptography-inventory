// Command pqc-inventory finds cryptography and ranks it by post-quantum risk.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/spf13/cobra"
)

// version is set at build time with -ldflags.
var version = "dev"

// Exit codes. CI needs to tell "found something" from "the scan didn't work".
const (
	exitOK        = 0
	exitThreshold = 1 // a finding reached --fail-on
	exitError     = 2 // bad usage, or the scan was incomplete
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := exitOK
	if err := newRootCmd(&code).ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		code = exitError
	}
	stop()
	os.Exit(code)
}

// newRootCmd builds the CLI. A command that succeeds but wants a non-zero exit
// sets *code; one that fails returns an error.
func newRootCmd(code *int) *cobra.Command {
	root := &cobra.Command{
		Use:           "pqc-inventory",
		Short:         "Find RSA, ECC and Diffie-Hellman, and rank what to replace first",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(newScanCmd(code), newVersionCmd())
	return root
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the version",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "pqc-inventory %s %s %s/%s\n",
				version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
			return err
		},
	}
}
