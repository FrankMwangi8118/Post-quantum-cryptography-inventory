package scanner

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestEndpoints(t *testing.T) {
	file := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(file, []byte("# servers\nA.example\n\nb.example:8443 # note\na.example:443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := Endpoints([]string{"@" + file, "c.example", "::1", "[::1]:8443", "192.0.2.1"}, 443)
	want := []string{"a.example:443", "b.example:8443", "c.example:443", "[::1]:443", "[::1]:8443", "192.0.2.1:443"}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("got %v, %v", got, err)
	}
	for _, bad := range []string{"https://a.example", "10.0.0.0/8", "*.example", "a:b:c", "a:0", "a:99999", "a:x", ":443", "a b", "@missing"} {
		if got, err := Endpoints([]string{bad}, 443); err == nil {
			t.Errorf("%q gave %v", bad, got)
		}
	}
	if err := os.WriteFile(file, []byte("ok\n10.0.0.0/8\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Endpoints([]string{"@" + file}, 443); err == nil || !strings.Contains(err.Error(), "hosts:2") {
		t.Errorf("the error should name the line, got %v", err)
	}
}

func listen(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // closed by the test
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l.Addr().String()
}

func TestNetworkLimits(t *testing.T) {
	address := listen(t)

	n := NewNetwork(1, 1000, time.Second)
	first, err := n.Dial(t.Context(), address)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := n.Dial(ctx, address); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a second connection got past the limit: %v", err)
	}
	_ = first.Close()
	_ = first.Close() // closing twice must not free two slots
	second, err := n.Dial(t.Context(), address)
	if err != nil {
		t.Fatal(err)
	}
	_ = second.Close()

	n = NewNetwork(10, 20, time.Second) // one every 50 ms
	start := time.Now()
	for range 4 {
		c, err := n.Dial(t.Context(), address)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
	}
	if took := time.Since(start); took < 140*time.Millisecond {
		t.Errorf("4 connections at 20 per second took only %v", took)
	}
}
