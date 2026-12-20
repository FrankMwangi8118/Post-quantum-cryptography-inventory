package ssh

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/FrankMwangi8118/pqc-inventory/internal/classify"
	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
	"github.com/FrankMwangi8118/pqc-inventory/internal/scanner"
)

// serve handles every connection to a local port.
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

func packet(payload []byte) []byte {
	const padding = 8
	b := binary.BigEndian.AppendUint32(nil, uint32(len(payload)+padding+1)) // #nosec G115 -- tiny
	b = append(b, padding)
	return append(append(b, payload...), make([]byte, padding)...)
}

func kexInit(lists ...string) []byte {
	b := append([]byte{20}, make([]byte, 16)...)
	for i := range 10 {
		list := ""
		if i < len(lists) {
			list = lists[i]
		}
		b = binary.BigEndian.AppendUint32(b, uint32(len(list))) // #nosec G115 -- tiny
		b = append(b, list...)
	}
	return packet(append(b, 0, 0, 0, 0, 0))
}

func scan(t *testing.T, address string) ([]model.Finding, error) {
	t.Helper()
	s := Scanner{Network: scanner.NewNetwork(2, 1000, 2*time.Second), Version: "1.0-test"}
	found, err := s.Scan(t.Context(), model.Target{Value: address})
	for i := range found {
		if found[i].Source != model.SourceSSH || found[i].Location.Asset != address {
			t.Errorf("finding isn't tied to the endpoint: %+v", found[i])
		}
		found[i] = classify.Classify(found[i])
	}
	return found, err
}

// summary is "what status: detail" for each finding.
func summary(fs []model.Finding) []string {
	var out []string
	for _, f := range fs {
		what := f.Algorithm.String()
		if f.Protocol != nil {
			what = f.Protocol.Name + " " + f.Protocol.Version
		}
		if f.Risk == model.RiskCritical {
			what += " CRITICAL"
		}
		detail, _, _ := strings.Cut(f.Detail, " (accepts")
		out = append(out, what+" "+string(f.Quantum)+": "+detail)
	}
	return out
}

func check(t *testing.T, got []model.Finding, want []string) {
	t.Helper()
	if s := summary(got); !slices.Equal(s, want) {
		t.Errorf("got\n  %s\nwant\n  %s", strings.Join(s, "\n  "), strings.Join(want, "\n  "))
	}
}

func TestRealServer(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		kex  []string
		want string
	}{
		"post-quantum": {[]string{"mlkem768x25519-sha256", "curve25519-sha256"}, "mlkem768x25519-sha256 pq-safe: key exchange a modern client gets"},
		"classical":    {[]string{"curve25519-sha256"}, "X25519 vulnerable: key exchange a modern client gets; no post-quantum method supported"},
	} {
		t.Run(name, func(t *testing.T) {
			config := &ssh.ServerConfig{NoClientAuth: true, ServerVersion: "SSH-2.0-Test"}
			config.KeyExchanges = tt.kex
			config.Ciphers = []string{"aes256-gcm@openssh.com"}
			config.AddHostKey(signer)
			address := serve(t, func(c net.Conn) { _, _, _, _ = ssh.NewServerConn(c, config) })

			found, err := scan(t, address)
			if err != nil {
				t.Fatal(err)
			}
			check(t, slices.DeleteFunc(found, func(f model.Finding) bool { return f.Usage == model.UsageIntegrity }), []string{
				"SSH 2.0 not-applicable: protocol version, Test",
				tt.want,
				"Ed25519 vulnerable: host key",
				"AES-GCM-256 resistant: cipher a modern client gets",
			})
		})
	}
}

// The fake records everything it receives: one banner and nothing more.
func TestOldServerAndNothingSentAfterTheBanner(t *testing.T) {
	received := make(chan []byte, 1)
	address := serve(t, func(c net.Conn) {
		_, _ = io.WriteString(c, "Authorised use only\r\nSSH-1.99-OpenSSH_5.3 old\r\n")
		_, _ = c.Write(kexInit(
			"diffie-hellman-group14-sha1,diffie-hellman-group1-sha1,ext-info-s",
			"rsa-sha2-512,rsa-sha2-256,ssh-rsa,ssh-dss,ecdsa-sha2-nistp256-cert-v01@openssh.com,ssh-new",
			"aes128-ctr,3des-cbc,arcfour256,arcfour128", "aes128-ctr,blowfish-cbc",
			"hmac-sha1,hmac-sha1-96,hmac-md5-etm@openssh.com", "hmac-sha2-256"))
		b, _ := io.ReadAll(c)
		received <- b
	})
	found, err := scan(t, address)
	if err != nil {
		t.Fatal(err)
	}
	check(t, found, []string{
		"SSH 1.99 not-applicable: protocol version, OpenSSH_5.3 old",
		"DH-2048 vulnerable: key exchange a modern client gets; no post-quantum method supported",
		"DH-2048 vulnerable: old key exchange accepted: diffie-hellman-group14-sha1",
		"DH-1024 CRITICAL vulnerable: old key exchange accepted: diffie-hellman-group1-sha1",
		"RSA vulnerable: host key",
		"RSA with SHA-1 CRITICAL vulnerable: host key",
		"DSA with SHA-1 CRITICAL vulnerable: host key",
		"ECDSA P-256 vulnerable: host key",
		"ssh-new unknown: host key",
		"AES-128 weakened: cipher a modern client gets",
		"3DES CRITICAL weakened: old cipher accepted",
		"RC4 CRITICAL weakened: old cipher accepted",
		"Blowfish weakened: old cipher accepted",
		"HMAC-SHA-1 weakened: old message authentication accepted",
		"HMAC-MD5 weakened: old message authentication accepted",
	})
	if got := string(<-received); got != "SSH-2.0-pqc-inventory_1.0_test\r\n" {
		t.Errorf("the server received %q", got)
	}
}

func TestSNTRUP(t *testing.T) {
	o := offer{kex: []string{"curve25519-sha256", "sntrup761x25519-sha512@openssh.com"}}
	got := classify.Classify(o.findings()[0])
	if got.Quantum != model.QuantumSafe || !strings.Contains(got.Recommendation, "NIST") {
		t.Errorf("got %+v", got)
	}
}

func TestSSH1Only(t *testing.T) {
	found, err := scan(t, serve(t, func(c net.Conn) { _, _ = io.WriteString(c, "SSH-1.5-Cisco\n") }))
	if err != nil {
		t.Fatal(err)
	}
	check(t, found, []string{"SSH 1.5 CRITICAL not-applicable: protocol version, Cisco"})
}

func TestServersThatMisbehave(t *testing.T) {
	banner := "SSH-2.0-x\r\n"
	for name, data := range map[string]string{
		"hangs up":         "",
		"not SSH":          "HTTP/1.1 400 Bad Request\r\n\r\n",
		"endless line":     strings.Repeat("x", 5000),
		"endless lines":    strings.Repeat("x\n", 500),
		"bad banner":       "SSH-2.0\r\n",
		"no KEXINIT":       banner,
		"huge packet":      banner + "\xff\xff\xff\xff\x00",
		"too much padding": banner + "\x00\x00\x00\x04\xff....",
		"other message":    banner + string(packet([]byte{1, 0, 0})),
		"short KEXINIT":    banner + string(packet([]byte{20, 0, 0})),
		"lying list":       banner + string(packet(append([]byte{20}, bytes.Repeat([]byte{0xff}, 40)...))),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := scan(t, serve(t, func(c net.Conn) { _, _ = io.WriteString(c, data) })); err == nil {
				t.Error("want an error")
			}
		})
	}
}

func TestCancel(t *testing.T) {
	address := serve(t, func(c net.Conn) { _, _ = io.ReadAll(c) }) // never answers
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	s := Scanner{Network: scanner.NewNetwork(1, 1000, time.Minute)}
	start := time.Now()
	if _, err := s.Scan(ctx, model.Target{Value: address}); err == nil || time.Since(start) > 5*time.Second {
		t.Errorf("got %v after %v", err, time.Since(start))
	}
}

func FuzzRead(f *testing.F) {
	f.Add([]byte("SSH-2.0-x\r\n" + string(kexInit("curve25519-sha256", "ssh-ed25519", "aes128-ctr"))))
	f.Fuzz(func(t *testing.T, data []byte) {
		if _, err := read(bufio.NewReader(bytes.NewReader(data))); errors.Is(err, io.ErrNoProgress) {
			t.Error(err)
		}
	})
}
