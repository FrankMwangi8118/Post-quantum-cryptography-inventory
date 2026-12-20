package scanner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Network opens connections for the probing scanners, within limits shared by
// all of them.
type Network struct {
	timeout time.Duration
	slots   chan struct{}

	mu       sync.Mutex
	interval time.Duration
	next     time.Time
}

// NewNetwork allows at most concurrency open connections and rate new ones per
// second, each with timeout to finish everything it does.
func NewNetwork(concurrency int, rate float64, timeout time.Duration) *Network {
	return &Network{
		timeout:  timeout,
		slots:    make(chan struct{}, concurrency),
		interval: time.Duration(float64(time.Second) / rate),
	}
}

// Dial connects to a host:port. The caller must close the connection, which
// also frees its slot. A failed attempt is retried once.
func (n *Network) Dial(ctx context.Context, address string) (net.Conn, error) {
	conn, err := n.dial(ctx, address)
	var dns *net.DNSError
	if err != nil && ctx.Err() == nil && (!errors.As(err, &dns) || !dns.IsNotFound) {
		conn, err = n.dial(ctx, address)
	}
	return conn, err
}

func (n *Network) dial(ctx context.Context, address string) (net.Conn, error) {
	select {
	case n.slots <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	release := sync.OnceFunc(func() { <-n.slots })
	if err := n.wait(ctx); err != nil {
		release()
		return nil, err
	}
	dialer := net.Dialer{Timeout: n.timeout}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err == nil {
		err = conn.SetDeadline(time.Now().Add(n.timeout))
	}
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		release()
		return nil, err
	}
	return &limitedConn{conn, release}, nil
}

// wait holds the caller until its turn under the rate limit.
func (n *Network) wait(ctx context.Context) error {
	n.mu.Lock()
	now := time.Now()
	if n.next.Before(now) {
		n.next = now
	}
	delay := n.next.Sub(now)
	n.next = n.next.Add(n.interval)
	n.mu.Unlock()

	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type limitedConn struct {
	net.Conn
	release func()
}

func (c *limitedConn) Close() error {
	defer c.release()
	return c.Conn.Close()
}

// Endpoints turns host[:port] and @file values into host:port, without
// duplicates. Files have one endpoint per line and may have # comments. Only
// single hosts are accepted, never ranges.
func Endpoints(values []string, defaultPort int) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	add := func(value string) error {
		address, err := endpoint(value, defaultPort)
		if err == nil && !seen[address] {
			seen[address] = true
			out = append(out, address)
		}
		return err
	}
	for _, value := range values {
		file, isFile := strings.CutPrefix(value, "@")
		if !isFile {
			if err := add(value); err != nil {
				return nil, err
			}
			continue
		}
		data, err := os.ReadFile(file) // #nosec G304 -- the user names this file
		if err != nil {
			return nil, err
		}
		n := 0
		for line := range strings.Lines(string(data)) {
			n++
			line, _, _ = strings.Cut(line, "#")
			if line = strings.TrimSpace(line); line == "" {
				continue
			}
			if err := add(line); err != nil {
				return nil, fmt.Errorf("%s:%d: %w", file, n, err)
			}
		}
	}
	return out, nil
}

func endpoint(value string, defaultPort int) (string, error) {
	if strings.Contains(value, "://") {
		return "", fmt.Errorf("%q is a URL: give only the host, e.g. example.com:443", value)
	}
	host, port := value, strconv.Itoa(defaultPort)
	bare := strings.TrimSuffix(strings.TrimPrefix(value, "["), "]")
	if net.ParseIP(bare) != nil {
		host = bare // an IPv6 address is full of colons, but has no port
	} else if strings.Contains(value, ":") {
		var err error
		if host, port, err = net.SplitHostPort(value); err != nil {
			return "", fmt.Errorf("%q isn't a host or host:port", value)
		}
	}
	if host == "" || strings.ContainsAny(host, "/*, \t") {
		return "", fmt.Errorf("%q isn't a single host: ranges and wildcards aren't scanned", value)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("%q has an invalid port", value)
	}
	return net.JoinHostPort(strings.ToLower(host), port), nil
}
