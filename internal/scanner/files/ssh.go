package files

import (
	"bytes"
	"crypto/dsa" //nolint:staticcheck // old SSH keys still use it
	"encoding/base64"
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/FrankMwangi8118/pqc-inventory/internal/classify"
	"github.com/FrankMwangi8118/pqc-inventory/internal/material"
	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
)

// sshKeyLine matches a public key as written in .pub files, authorized_keys
// and known_hosts. The blob always starts with a length whose first bytes are
// zero, hence AAAA.
var sshKeyLine = regexp.MustCompile(`(?:^|[\s"',])((?:sk-)?(?:ssh|ecdsa)-[a-z0-9@.-]+)[ \t]+(AAAA[0-9A-Za-z+/]+=*)`)

func parseSSHPublicKeys(data []byte, name string) []model.Finding {
	if !bytes.Contains(data, []byte(" AAAA")) && !bytes.Contains(data, []byte("\tAAAA")) {
		return nil
	}
	detail := "SSH public key"
	switch {
	case strings.HasPrefix(name, "known_hosts"), strings.HasPrefix(name, "ssh_known_hosts"):
		detail = "SSH host key"
	case strings.HasPrefix(name, "authorized_keys"):
		detail = "authorized SSH key"
	}
	var found []model.Finding
	line := 0
	for text := range bytes.SplitSeq(data, []byte("\n")) {
		line++
		if bytes.HasPrefix(bytes.TrimSpace(text), []byte("#")) {
			continue
		}
		for _, m := range sshKeyLine.FindAllSubmatch(text, -1) {
			blob, err := base64.StdEncoding.DecodeString(string(m[2]))
			if err != nil {
				continue
			}
			f := sshKey(blob, detail)
			if f.Algorithm.Primitive == model.PrimitiveUnknown {
				f.Algorithm.Name = string(m[1])
			}
			f.Location.Line = line
			found = append(found, f)
		}
	}
	return found
}

// sshKey describes a public key in SSH wire format. Its type is identified from
// the key itself: "ssh-rsa" here is a key type and says nothing about SHA-1.
func sshKey(blob []byte, detail string) model.Finding {
	f := material.Unreadable(detail)
	if key, err := ssh.ParsePublicKey(blob); err == nil {
		if cert, ok := key.(*ssh.Certificate); ok {
			key = cert.Key
		}
		if k, ok := key.(ssh.CryptoPublicKey); ok {
			pub := k.CryptoPublicKey()
			if d, ok := pub.(*dsa.PublicKey); ok {
				f = material.Key(classify.Ref{Name: "DSA", Size: d.P.BitLen()}, detail)
			} else if pf, ok := publicFinding(pub, detail); ok {
				f = pf
			}
		}
		if f.Algorithm.Primitive == model.PrimitiveUnknown {
			f.Algorithm.Name = key.Type()
		}
	}
	f.Usage = model.UsageSignature // SSH keys only ever sign
	return f
}

// openSSHPrivateKey reads the header of an OpenSSH private key. The public key
// is stored there in the clear, even when the key has a passphrase, so the
// private section is never decoded.
func openSSHPrivateKey(data []byte) model.Finding {
	var header struct {
		Cipher, KDF, KDFOptions string
		Keys                    uint32
		Public                  []byte
		Rest                    []byte `ssh:"rest"`
	}
	body, ok := bytes.CutPrefix(data, []byte("openssh-key-v1\x00"))
	if !ok || ssh.Unmarshal(body, &header) != nil {
		// Say the worst that could be true: an unencrypted key.
		return privateKey(material.Unreadable("SSH private key that couldn't be read"), false)
	}
	if header.Cipher == "none" {
		return privateKey(sshKey(header.Public, "SSH private key, not encrypted"), false)
	}
	return privateKey(sshKey(header.Public, "SSH private key, encrypted"), true)
}
