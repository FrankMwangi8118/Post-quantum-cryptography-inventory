// Package ssh reads the algorithms an SSH server offers.
//
// Straight after the version banners, and before any authentication, a server
// sends a KEXINIT message listing everything it supports. The scanner sends
// its banner, reads that one message and disconnects (ADR 0005).
package ssh

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/FrankMwangi8118/pqc-inventory/internal/classify"
	"github.com/FrankMwangi8118/pqc-inventory/internal/material"
	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
	"github.com/FrankMwangi8118/pqc-inventory/internal/scanner"
)

// Scanner implements scanner.Scanner.
type Scanner struct {
	Network *scanner.Network
	Version string // this program's, for the banner
}

// Name implements scanner.Scanner.
func (Scanner) Name() string { return "ssh" }

// Scan implements scanner.Scanner. target is a host:port.
func (s Scanner) Scan(ctx context.Context, target model.Target) ([]model.Finding, error) {
	conn, err := s.Network.Dial(ctx, target.Value)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	// Unblocks reads if the scan is cancelled.
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()

	// The banner tells whoever reads the server's log what this was. The
	// protocol doesn't allow "-" or spaces in the last part.
	name := strings.NewReplacer("-", "_", " ", "_").Replace(s.Version)
	if _, err := fmt.Fprintf(conn, "SSH-2.0-pqc-inventory_%s\r\n", name); err != nil {
		return nil, err
	}
	found, err := read(bufio.NewReader(conn))
	for i := range found {
		found[i].Source = model.SourceSSH
		found[i].Location.Asset = target.Value
	}
	return found, err
}

func read(r *bufio.Reader) ([]model.Finding, error) {
	version, software, err := readBanner(r)
	if err != nil {
		return nil, err
	}
	found := []model.Finding{{
		AssetType: model.AssetProtocol, Detail: "protocol version, " + software,
		Protocol: &model.Protocol{Name: "SSH", Version: version},
	}}
	if version != "2.0" && version != "1.99" {
		return found, nil // SSH 1 has no KEXINIT
	}
	o, err := readKexInit(r)
	if err != nil {
		return found, err
	}
	return append(found, o.findings()...), nil
}

// readBanner finds the "SSH-2.0-software comments" line. Servers may send other
// lines before it.
func readBanner(r *bufio.Reader) (version, software string, err error) {
	const maxLines, maxLength = 50, 1024
	for range maxLines {
		var line []byte
		for {
			b, err := r.ReadByte()
			if err != nil {
				return "", "", fmt.Errorf("read SSH banner: %w", err)
			}
			if b == '\n' {
				break
			}
			if line = append(line, b); len(line) > maxLength {
				return "", "", errors.New("the server doesn't speak SSH on this port")
			}
		}
		rest, ok := strings.CutPrefix(strings.TrimRight(string(line), "\r"), "SSH-")
		if !ok {
			continue
		}
		version, software, ok = strings.Cut(rest, "-")
		if !ok || version == "" {
			return "", "", errors.New("malformed SSH banner")
		}
		return version, software, nil
	}
	return "", "", errors.New("the server doesn't speak SSH on this port")
}

// offer is what a server supports, in its own order.
type offer struct{ kex, hostKeys, ciphers, macs []string }

func readKexInit(r io.Reader) (offer, error) {
	const (
		kexInit   = 20
		maxPacket = 35000 // what RFC 4253 requires everyone to handle
	)
	var header [5]byte // packet length, then padding length
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return offer{}, fmt.Errorf("read KEXINIT: %w", err)
	}
	length, padding := int64(binary.BigEndian.Uint32(header[:])), int64(header[4])
	if length > maxPacket || length < padding+2 {
		return offer{}, errors.New("malformed SSH packet")
	}
	packet := make([]byte, length-1)
	if _, err := io.ReadFull(r, packet); err != nil {
		return offer{}, fmt.Errorf("read KEXINIT: %w", err)
	}
	payload := packet[:length-1-padding]
	if payload[0] != kexInit {
		return offer{}, fmt.Errorf("expected KEXINIT, got message %d", payload[0])
	}
	if len(payload) < 17 {
		return offer{}, errors.New("malformed KEXINIT")
	}
	rest := payload[17:] // after the type and a random cookie

	var lists [6][]string
	for i := range lists {
		if len(rest) < 4 {
			return offer{}, errors.New("malformed KEXINIT")
		}
		n := int64(binary.BigEndian.Uint32(rest))
		if n > int64(len(rest)-4) {
			return offer{}, errors.New("malformed KEXINIT")
		}
		if n > 0 {
			lists[i] = strings.Split(string(rest[4:4+n]), ",")
		}
		rest = rest[4+n:]
	}
	// Ciphers and MACs are listed once for each direction.
	return offer{lists[0], lists[1], union(lists[2], lists[3]), union(lists[4], lists[5])}, nil
}

func union(a, b []string) []string {
	out := slices.Clone(a)
	for _, s := range b {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// method is a key-exchange method and how to identify it.
type method struct {
	name string
	ref  classify.Ref
}

// methods is in the order a current OpenSSH client prefers. In SSH the
// client's order decides, so the first one the server also has is what gets
// used.
var methods = []method{
	{"mlkem768x25519-sha256", classify.Ref{Name: "mlkem768x25519-sha256"}},
	{"sntrup761x25519-sha512", classify.Ref{Name: "sntrup761x25519-sha512"}},
	{"sntrup761x25519-sha512@openssh.com", classify.Ref{Name: "sntrup761x25519-sha512"}},
	{"curve25519-sha256", classify.Ref{Name: "X25519"}},
	{"curve25519-sha256@libssh.org", classify.Ref{Name: "X25519"}},
	{"ecdh-sha2-nistp256", classify.Ref{Name: "ECDH", Curve: "P-256"}},
	{"ecdh-sha2-nistp384", classify.Ref{Name: "ECDH", Curve: "P-384"}},
	{"ecdh-sha2-nistp521", classify.Ref{Name: "ECDH", Curve: "P-521"}},
	{"diffie-hellman-group-exchange-sha256", classify.Ref{Name: "DH"}},
	{"diffie-hellman-group16-sha512", classify.Ref{Name: "DH", Size: 4096}},
	{"diffie-hellman-group18-sha512", classify.Ref{Name: "DH", Size: 8192}},
	{"diffie-hellman-group14-sha256", classify.Ref{Name: "DH", Size: 2048}},
	// Not offered by current clients.
	{"mlkem1024nistp384-sha384", classify.Ref{Name: "mlkem1024nistp384-sha384"}},
	{"mlkem768nistp256-sha256", classify.Ref{Name: "mlkem768nistp256-sha256"}},
	{"diffie-hellman-group17-sha512", classify.Ref{Name: "DH", Size: 6144}},
	{"diffie-hellman-group15-sha512", classify.Ref{Name: "DH", Size: 3072}},
	{"diffie-hellman-group-exchange-sha1", classify.Ref{Name: "DH"}},
	{"diffie-hellman-group14-sha1", classify.Ref{Name: "DH", Size: 2048}},
	{"diffie-hellman-group1-sha1", classify.Ref{Name: "DH", Size: 1024}},
}

// ciphers is also in a current OpenSSH client's order.
var ciphers = []method{
	{"chacha20-poly1305@openssh.com", classify.Ref{Name: "ChaCha20-Poly1305"}},
	{"aes128-gcm@openssh.com", classify.Ref{Name: "AES-GCM", Size: 128}},
	{"aes256-gcm@openssh.com", classify.Ref{Name: "AES-GCM", Size: 256}},
	{"aes128-ctr", classify.Ref{Name: "AES", Size: 128}},
	{"aes192-ctr", classify.Ref{Name: "AES", Size: 192}},
	{"aes256-ctr", classify.Ref{Name: "AES", Size: 256}},
	{"aes128-cbc", classify.Ref{Name: "AES", Size: 128}},
	{"aes192-cbc", classify.Ref{Name: "AES", Size: 192}},
	{"aes256-cbc", classify.Ref{Name: "AES", Size: 256}},
}

// oldCiphers are reported whenever they're accepted, by the start of the name.
var oldCiphers = []struct{ prefix, name string }{
	{"3des-", "3DES"}, {"des-", "DES"}, {"arcfour", "RC4"}, {"blowfish-", "Blowfish"}, {"cast128-", "CAST-128"},
}

func (o offer) findings() []model.Finding {
	var found []model.Finding
	add := func(ref classify.Ref, usage model.Usage, detail string) {
		f := material.Key(ref, detail)
		f.AssetType, f.Usage = model.AssetAlgorithm, usage
		for _, old := range found {
			if old.Algorithm == f.Algorithm && old.Detail == f.Detail {
				return
			}
		}
		found = append(found, f)
	}

	// Signals such as "ext-info-s" share the list with real methods.
	kex := slices.DeleteFunc(slices.Clone(o.kex), func(s string) bool {
		return strings.HasPrefix(s, "ext-info-") || strings.HasPrefix(s, "kex-strict-")
	})
	if best, ok := choose(methods, kex); ok {
		detail := "key exchange a modern client gets"
		if a, _ := classify.Identify(best.ref); a.Primitive != model.PrimitiveCombiner {
			detail += "; no post-quantum method supported"
		}
		add(best.ref, model.UsageKeyExchange, detail+" (accepts "+strings.Join(kex, ", ")+")")
	}
	for _, name := range kex {
		if strings.HasPrefix(name, "diffie-hellman-") && strings.HasSuffix(name, "-sha1") {
			i := slices.IndexFunc(methods, func(m method) bool { return m.name == name })
			if i >= 0 {
				add(methods[i].ref, model.UsageKeyExchange, "old key exchange accepted: "+name)
			}
		}
	}

	for _, name := range o.hostKeys {
		add(hostKey(name), model.UsageSignature, "host key")
	}

	if best, ok := choose(ciphers, o.ciphers); ok {
		add(best.ref, model.UsageEncryption, "cipher a modern client gets")
	}
	for _, name := range o.ciphers {
		for _, old := range oldCiphers {
			if strings.HasPrefix(name, old.prefix) {
				add(classify.Ref{Name: old.name}, model.UsageEncryption, "old cipher accepted")
			}
		}
	}
	for _, name := range o.macs {
		for prefix, hash := range map[string]string{"hmac-md5": "MD5", "hmac-sha1": "SHA-1"} {
			if strings.HasPrefix(name, prefix) {
				add(classify.Ref{Name: "HMAC", Digest: hash}, model.UsageIntegrity, "old message authentication accepted")
			}
		}
	}
	return found
}

// choose returns the first known method the server has, or its own first one
// if none is known.
func choose(known []method, offered []string) (method, bool) {
	for _, m := range known {
		if slices.Contains(offered, m.name) {
			return m, true
		}
	}
	if len(offered) == 0 {
		return method{}, false
	}
	return method{offered[0], classify.Ref{Name: offered[0]}}, true
}

// hostKey identifies a host key algorithm. Here, unlike in a key file,
// "ssh-rsa" means signing with SHA-1.
func hostKey(name string) classify.Ref {
	base := strings.TrimSuffix(name, "@openssh.com")
	base = strings.TrimSuffix(base, "-cert-v01")
	base = strings.TrimPrefix(base, "sk-") // hardware keys sign the same way
	switch base {
	case "rsa-sha2-256", "rsa-sha2-512":
		return classify.Ref{Name: "RSA"} // one key, two ways of signing
	}
	if curve, ok := strings.CutPrefix(base, "ecdsa-sha2-"); ok {
		return classify.Ref{Name: "ECDSA", Curve: curve}
	}
	return classify.Ref{Name: base} // ssh-rsa, ssh-dss, ssh-ed25519, or unknown
}
