package tls

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FrankMwangi8118/pqc-inventory/internal/classify"
	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
	"github.com/FrankMwangi8118/pqc-inventory/internal/scanner"
)

var now = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

// serve runs handle for every connection to a local port.
func serve(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // closed by the test
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				handle(c)
			}()
		}
	}()
	return l.Addr().String()
}

func certificate(t *testing.T, notAfter time.Time, useRSA bool) tls.Certificate {
	t.Helper()
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "server.test"},
		NotBefore: now.AddDate(-2, 0, 0), NotAfter: notAfter,
	}
	cert := tls.Certificate{PrivateKey: ec}
	var der []byte
	if useRSA {
		key, kerr := rsa.GenerateKey(rand.Reader, 2048)
		if kerr != nil {
			t.Fatal(kerr)
		}
		cert.PrivateKey = key
		der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	} else {
		der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, ec.Public(), ec)
	}
	if err != nil {
		t.Fatal(err)
	}
	cert.Certificate = [][]byte{der}
	return cert
}

func tlsServer(t *testing.T, config *tls.Config) string {
	t.Helper()
	if config.Certificates == nil {
		config.Certificates = []tls.Certificate{certificate(t, now.AddDate(1, 0, 0), false)}
	}
	return serve(t, func(c net.Conn) { _ = tls.Server(c, config).HandshakeContext(t.Context()) })
}

func scan(t *testing.T, address string) ([]model.Finding, error) {
	t.Helper()
	s := Scanner{Network: scanner.NewNetwork(4, 1000, 2*time.Second), Now: func() time.Time { return now }}
	found, err := s.Scan(t.Context(), model.Target{Value: address})
	for i := range found {
		if found[i].Source != model.SourceTLS || found[i].Location.Asset != address {
			t.Errorf("finding isn't tied to the endpoint: %+v", found[i])
		}
		found[i] = classify.Classify(found[i])
	}
	return found, err
}

// summary is "what: detail" for each finding.
func summary(fs []model.Finding) []string {
	var out []string
	for _, f := range fs {
		what := f.Algorithm.String()
		if f.Protocol != nil {
			what = f.Protocol.Name + " " + f.Protocol.Version
		}
		out = append(out, what+": "+f.Detail)
	}
	return out
}

func TestServers(t *testing.T) {
	hybrid := []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	classical := []tls.CurveID{tls.X25519}
	const ecdheRSA = tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256

	tests := map[string]struct {
		config *tls.Config
		want   []string
	}{
		"hybrid on": {
			&tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: hybrid},
			[]string{
				"TLS 1.3: protocol version accepted",
				"X25519MLKEM768: key exchange a modern client gets (accepts X25519MLKEM768, X25519)",
				"AES-GCM-128: cipher a modern client gets",
				"EC P-256: certificate for server.test",
			},
		},
		"hybrid off": {
			&tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: classical},
			[]string{
				"TLS 1.3: protocol version accepted",
				"X25519: key exchange a modern client gets; no post-quantum group supported (accepts X25519)",
				"AES-GCM-128: cipher a modern client gets",
				"EC P-256: certificate for server.test",
			},
		},
		"TLS 1.2 only": {
			&tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, CurvePreferences: classical},
			[]string{
				"TLS 1.2: protocol version accepted",
				"X25519: key exchange a modern client gets; post-quantum groups need TLS 1.3",
				"AES-GCM-128: cipher a modern client gets",
				"EC P-256: certificate for server.test",
			},
		},
		"expired certificate": {
			&tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: hybrid, Certificates: []tls.Certificate{certificate(t, now.AddDate(-1, 0, 0), false)}},
			[]string{
				"TLS 1.3: protocol version accepted",
				"X25519MLKEM768: key exchange a modern client gets (accepts X25519MLKEM768, X25519)",
				"AES-GCM-128: cipher a modern client gets",
				"EC P-256: certificate for server.test, expired 2025-12-20",
			},
		},
		"client certificate required": {
			&tls.Config{MaxVersion: tls.VersionTLS12, CurvePreferences: classical, ClientAuth: tls.RequireAnyClientCert},
			[]string{
				"TLS 1.2: protocol version accepted",
				"X25519: key exchange a modern client gets; post-quantum groups need TLS 1.3",
				"AES-GCM-128: cipher a modern client gets",
				"EC P-256: certificate for server.test",
			},
		},
		"old versions and ciphers": {
			&tls.Config{
				MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12, CurvePreferences: classical,
				Certificates: []tls.Certificate{certificate(t, now.AddDate(1, 0, 0), true)},
				CipherSuites: []uint16{ecdheRSA, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA},
			},
			[]string{
				"TLS 1.2: protocol version accepted", "TLS 1.1: protocol version accepted", "TLS 1.0: protocol version accepted",
				"X25519: key exchange a modern client gets; post-quantum groups need TLS 1.3",
				"AES-GCM-128: cipher a modern client gets",
				"RSA-2048: certificate for server.test",
				"RC4: old cipher accepted", "3DES: old cipher accepted",
				"RSA: RSA key exchange accepted, with no forward secrecy",
			},
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			found, err := scan(t, tlsServer(t, tt.config))
			if err != nil {
				t.Fatal(err)
			}
			if got := summary(found); !slices.Equal(got, tt.want) {
				t.Errorf("got\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(tt.want, "\n  "))
			}
		})
	}
}

// Every group the Go server can do, one at a time.
func TestAcceptsMatchesTheServer(t *testing.T) {
	for _, only := range groups {
		address := tlsServer(t, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.CurveID(only.id)}})
		p := probe{net: scanner.NewNetwork(1, 1000, 2*time.Second), address: address}
		for _, g := range groups {
			got, err := p.accepts(t.Context(), g)
			if err != nil {
				t.Fatal(err)
			}
			if got != (g.id == only.id) {
				t.Errorf("server with only %s: accepts(%s) = %v", only.name, g.name, got)
			}
		}
	}
}

func TestServersThatMisbehave(t *testing.T) {
	for name, handle := range map[string]func(net.Conn){
		"not TLS":     func(c net.Conn) { _, _ = io.WriteString(c, "SSH-2.0-OpenSSH_10.0\r\n") },
		"HTTP":        func(c net.Conn) { _, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\n\r\n") },
		"hangs up":    func(net.Conn) {},
		"cut short":   func(c net.Conn) { _, _ = c.Write([]byte{22, 3, 3, 0, 80, 2, 0, 0, 76}) },
		"only alerts": func(c net.Conn) { _, _ = c.Write([]byte{21, 3, 3, 0, 2, 2, 40}) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			found, err := scan(t, serve(t, handle))
			if err == nil || len(found) != 0 {
				t.Errorf("got %v, %v; want an error and no findings", summary(found), err)
			}
		})
	}
	if _, err := scan(t, "127.0.0.1:1"); err == nil {
		t.Error("a closed port should be an error")
	}
}

func TestServerNameIsSent(t *testing.T) {
	names := make(chan string, 64)
	config := &tls.Config{MinVersion: tls.VersionTLS13, GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		names <- h.ServerName
		return nil, nil
	}}
	address := tlsServer(t, config)
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scan(t, "localhost:"+port); err != nil {
		t.Fatal(err)
	}
	close(names)
	named, unnamed := 0, 0
	for name := range names {
		if name == "localhost" {
			named++
		} else {
			unnamed++
		}
	}
	// SSL 3.0 has no extensions, so its one hello can't carry a name.
	if named < 10 || unnamed != 1 {
		t.Errorf("%d hellos with the name and %d without", named, unnamed)
	}
}

// record wraps a ServerHello body the way a server would.
func record(message ...byte) []byte {
	return append([]byte{22, 3, 3}, vector16(message)...)
}

func TestReadAnswer(t *testing.T) {
	hello := append([]byte{3, 3}, make([]byte, 32)...)
	hello = append(hello, 0, 0xC0, 0x2F, 0) // no session ID, suite, no compression
	message := append([]byte{2, 0}, vector16(hello)...)
	dh := append([]byte{12, 0}, vector16(vector16(append([]byte{0, 0x7F}, make([]byte, 127)...)))...)

	// A warning alert first, and the hello split over two records.
	flight := slices.Concat([]byte{21, 3, 3, 0, 2, 1, 112}, record(message[:10]...), record(message[10:]...), record(dh...))
	a, err := readAnswer(bytes.NewReader(flight), true)
	if err != nil || a.version != tls12 || a.suite != 0xC02F || a.dhBits != 1023 {
		t.Errorf("got %+v, %v", a, err)
	}

	// A server that never stops talking.
	endless := io.MultiReader(bytes.NewReader(bytes.Repeat(record(append([]byte{11, 0, 0x3F, 0xFC}, make([]byte, 0x3FFC)...)...), 40)))
	if _, err := readAnswer(endless, false); err == nil {
		t.Error("an endless flight should be cut off")
	}
}

func FuzzReadAnswer(f *testing.F) {
	f.Add(record(2, 0, 0, 4, 3, 3, 0, 0))
	f.Add([]byte{21, 3, 3, 0, 2, 2, 40})
	f.Fuzz(func(_ *testing.T, data []byte) { _, _ = readAnswer(bytes.NewReader(data), true) }) // must not panic
}
