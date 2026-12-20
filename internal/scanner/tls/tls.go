// Package tls probes TLS endpoints for versions, groups, certificates and
// ciphers. It never authenticates and sends no application data (ADR 0005).
package tls

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/FrankMwangi8118/pqc-inventory/internal/classify"
	"github.com/FrankMwangi8118/pqc-inventory/internal/material"
	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
	"github.com/FrankMwangi8118/pqc-inventory/internal/scanner"
)

// group is a key-exchange group worth asking about.
type group struct {
	id    uint16
	name  string
	ref   classify.Ref
	isPQC bool
}

var groups = []group{
	{0x11EC, "X25519MLKEM768", classify.Ref{Name: "X25519MLKEM768"}, true},
	{0x11EB, "SecP256r1MLKEM768", classify.Ref{Name: "SecP256r1MLKEM768"}, true},
	{0x11ED, "SecP384r1MLKEM1024", classify.Ref{Name: "SecP384r1MLKEM1024"}, true},
	{0x001D, "X25519", classify.Ref{Name: "X25519"}, false},
	{0x0017, "P-256", classify.Ref{Name: "ECDH", Curve: "P-256"}, false},
	{0x0018, "P-384", classify.Ref{Name: "ECDH", Curve: "P-384"}, false},
	{0x0019, "P-521", classify.Ref{Name: "ECDH", Curve: "P-521"}, false},
}

var classicalGroups = []uint16{0x001D, 0x0017, 0x0018, 0x0019}

// Cipher suites by what's wrong with them.
var (
	ecdheSuites  = []uint16{0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC009, 0xC013, 0xC00A, 0xC014, 0xC023, 0xC027, 0xC024, 0xC028}
	dheSuites    = []uint16{0x009E, 0x009F, 0xCCAA, 0x0033, 0x0039, 0x0067, 0x006B, 0x0016}
	rsaSuites    = []uint16{0x009C, 0x009D, 0x002F, 0x0035, 0x003C, 0x003D, 0x000A, 0x0005, 0x0004}
	tripleSuites = []uint16{0xC008, 0xC012, 0x0016, 0x000A}
	rc4Suites    = []uint16{0xC007, 0xC011, 0x0005, 0x0004}
	desSuites    = []uint16{0x0009, 0x0015, 0x0008, 0x0014}
	anySuites    = slices.Concat(ecdheSuites, dheSuites, rsaSuites, tripleSuites, rc4Suites, desSuites)
)

// Scanner implements scanner.Scanner.
type Scanner struct {
	Network *scanner.Network
	Now     func() time.Time // for spotting expired certificates
}

// Name implements scanner.Scanner.
func (Scanner) Name() string { return "tls" }

// Scan implements scanner.Scanner. target is a host:port.
func (s Scanner) Scan(ctx context.Context, target model.Target) ([]model.Finding, error) {
	p := probe{net: s.Network, address: target.Value, now: s.Now()}
	if host, _, err := net.SplitHostPort(target.Value); err != nil {
		return nil, err
	} else if net.ParseIP(host) == nil {
		p.server = host
	}
	err := p.run(ctx)
	for i := range p.findings {
		p.findings[i].Source = model.SourceTLS
		p.findings[i].Location.Asset = target.Value
	}
	return p.findings, err
}

type probe struct {
	net      *scanner.Network
	address  string
	server   string // for SNI
	now      time.Time
	findings []model.Finding
}

func (p *probe) add(f model.Finding) { p.findings = append(p.findings, f) }

// run stops at the first connection that can't be made: the server was there a
// moment ago, so what's left unanswered must be reported, not guessed.
func (p *probe) run(ctx context.Context) error {
	// An ordinary handshake first, as a modern client would do it.
	modern, err := p.handshake(ctx, &tls.Config{MinVersion: tls.VersionTLS12}) // #nosec G402 -- see handshake
	if err != nil {
		return err
	}
	var versions []uint16
	if modern != nil && modern.Version == tls.VersionTLS13 {
		versions = append(versions, tls13)
	}
	for _, v := range []uint16{tls12, tls11, tls10, ssl30} {
		a, err := p.ask(ctx, hello{version: v, suites: anySuites, groups: classicalGroups}, false)
		if err != nil {
			return err
		}
		if a.version == v {
			versions = append(versions, v)
		}
	}
	if len(versions) == 0 {
		return errors.New("no TLS version was accepted")
	}
	for _, v := range versions {
		name, number := "TLS", fmt.Sprintf("1.%d", int(v)-tls10)
		if v == ssl30 {
			name, number = "SSL", "3.0"
		}
		p.add(model.Finding{
			AssetType: model.AssetProtocol, Detail: "protocol version accepted",
			Protocol: &model.Protocol{Name: name, Version: number},
		})
	}

	if modern != nil {
		if err := p.keyExchange(ctx, modern); err != nil {
			return err
		}
		p.cipher(modern.CipherSuite)
		p.certificates(modern)
	}
	return p.weakSuites(ctx, versions)
}

// keyExchange reports what a modern client gets, and whether the server could
// do better.
func (p *probe) keyExchange(ctx context.Context, modern *tls.ConnectionState) error {
	var accepted []string
	hybrid := false
	if modern.Version == tls.VersionTLS13 {
		for _, g := range groups {
			ok, err := p.accepts(ctx, g)
			if err != nil {
				return err
			}
			if ok {
				accepted = append(accepted, g.name)
				hybrid = hybrid || g.isPQC
			}
		}
	}

	i := slices.IndexFunc(groups, func(g group) bool { return g.id == uint16(modern.CurveID) })
	if i < 0 {
		if modern.CurveID != 0 {
			f := material.Named(modern.CurveID.String(), "key exchange a modern client gets")
			f.AssetType, f.Usage = model.AssetAlgorithm, model.UsageKeyExchange
			p.add(f)
		} else if strings.Contains(tls.CipherSuiteName(modern.CipherSuite), "_ECDHE_") {
			// The handshake broke off before the server named its curve.
			f := material.Named("ECDH", "key exchange a modern client gets; post-quantum groups need TLS 1.3")
			f.AssetType, f.Usage = model.AssetAlgorithm, model.UsageKeyExchange
			p.add(f)
		}
		return nil // otherwise it's RSA key exchange, which weakSuites reports
	}
	chosen := groups[i]
	detail := "key exchange a modern client gets"
	switch {
	case chosen.isPQC:
	case modern.Version != tls.VersionTLS13:
		detail += "; post-quantum groups need TLS 1.3"
	case hybrid:
		detail += "; a post-quantum group is supported but not preferred"
	default:
		detail += "; no post-quantum group supported"
	}
	if len(accepted) > 0 {
		detail += " (accepts " + strings.Join(accepted, ", ") + ")"
	}
	f := material.Key(chosen.ref, detail)
	f.AssetType, f.Usage = model.AssetAlgorithm, model.UsageKeyExchange
	p.add(f)
	return nil
}

// accepts asks for one group with no key share. A server that supports it has
// to answer with a HelloRetryRequest naming it.
func (p *probe) accepts(ctx context.Context, g group) (bool, error) {
	a, err := p.ask(ctx, hello{version: tls13, suites: tls13Suites, groups: []uint16{g.id}}, false)
	if err != nil {
		return false, err
	}
	if a.retry && a.group == g.id {
		return true, nil
	}
	if g.id != uint16(tls.X25519MLKEM768) {
		return false, nil
	}
	// A server might just handle the empty key share badly, so a "no" to the
	// group that matters most is checked with a real handshake.
	state, err := p.handshake(ctx, &tls.Config{ // #nosec G402 -- see handshake
		MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	})
	return state != nil, err
}

func (p *probe) cipher(suite uint16) {
	name := tls.CipherSuiteName(suite)
	var ref classify.Ref
	for _, c := range []struct {
		part string
		ref  classify.Ref
	}{
		{"AES_128_GCM", classify.Ref{Name: "AES-GCM", Size: 128}},
		{"AES_256_GCM", classify.Ref{Name: "AES-GCM", Size: 256}},
		{"CHACHA20_POLY1305", classify.Ref{Name: "ChaCha20-Poly1305"}},
		{"AES_128_CBC", classify.Ref{Name: "AES", Size: 128}},
		{"AES_256_CBC", classify.Ref{Name: "AES", Size: 256}},
	} {
		if strings.Contains(name, c.part) {
			ref = c.ref
		}
	}
	if ref.Name == "" {
		return // RC4 and 3DES, which weakSuites reports
	}
	f := material.Key(ref, "cipher a modern client gets")
	f.AssetType, f.Usage = model.AssetAlgorithm, model.UsageEncryption
	p.add(f)
}

func (p *probe) certificates(state *tls.ConnectionState) {
	for _, c := range state.PeerCertificates {
		for _, f := range material.Certificate(c.Raw) {
			if p.now.After(c.NotAfter) {
				f.Detail += ", expired " + c.NotAfter.UTC().Format(time.DateOnly)
			}
			p.add(f)
		}
	}
}

// weakSuites offers only one kind of old cipher suite at a time, to see if the
// server takes it.
func (p *probe) weakSuites(ctx context.Context, versions []uint16) error {
	// Old suites don't exist in TLS 1.3, and one version is enough to ask.
	i := slices.IndexFunc(versions, func(v uint16) bool { return v <= tls12 })
	if i < 0 {
		return nil
	}
	for _, kind := range []struct {
		suites []uint16
		ref    classify.Ref
		usage  model.Usage
		detail string
	}{
		{rc4Suites, classify.Ref{Name: "RC4"}, model.UsageEncryption, "old cipher accepted"},
		{desSuites, classify.Ref{Name: "DES"}, model.UsageEncryption, "old cipher accepted"},
		{tripleSuites, classify.Ref{Name: "3DES"}, model.UsageEncryption, "old cipher accepted"},
		{rsaSuites, classify.Ref{Name: "RSA"}, model.UsageKeyExchange, "RSA key exchange accepted, with no forward secrecy"},
		{dheSuites, classify.Ref{Name: "DH"}, model.UsageKeyExchange, "Diffie-Hellman key exchange accepted"},
	} {
		a, err := p.ask(ctx, hello{version: versions[i], suites: kind.suites, groups: classicalGroups}, kind.ref.Name == "DH")
		if err != nil {
			return err
		}
		if !slices.Contains(kind.suites, a.suite) {
			continue
		}
		kind.ref.Size = a.dhBits
		f := material.Key(kind.ref, kind.detail)
		f.AssetType, f.Usage = model.AssetAlgorithm, kind.usage
		p.add(f)
	}
	return nil
}

// ask sends one hand-made hello. A server that hangs up or stays silent instead
// of sending an alert has refused too; only failing to connect is an error.
func (p *probe) ask(ctx context.Context, h hello, wantDH bool) (answer, error) {
	conn, err := p.net.Dial(ctx, p.address)
	if err != nil {
		return answer{}, err
	}
	defer func() { _ = conn.Close() }()
	h.server = p.server
	a, err := ask(conn, h, wantDH)
	if err != nil {
		return answer{refused: true}, ctx.Err()
	}
	return a, nil
}

// handshake connects with crypto/tls and returns what was negotiated, or nil
// if the server refused. The certificate isn't verified: the point is to record
// what's there, broken or not, and nothing is sent over the connection.
func (p *probe) handshake(ctx context.Context, config *tls.Config) (*tls.ConnectionState, error) {
	conn, err := p.net.Dial(ctx, p.address)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	config.ServerName = p.server
	config.InsecureSkipVerify = true // #nosec G402 -- as above
	var state *tls.ConnectionState
	// Called once the server's certificate is in, so this also works when the
	// server goes on to demand a client certificate.
	config.VerifyConnection = func(s tls.ConnectionState) error {
		state = &s
		return nil
	}
	client := tls.Client(conn, config)
	if err := client.HandshakeContext(ctx); err != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if state != nil {
		// In TLS 1.2 the group is only known after the certificate.
		state.CurveID = client.ConnectionState().CurveID
	}
	return state, nil
}
