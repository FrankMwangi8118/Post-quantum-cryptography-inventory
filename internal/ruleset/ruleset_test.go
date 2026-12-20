package ruleset

import (
	"strings"
	"testing"
	"testing/fstest"

	"github.com/FrankMwangi8118/pqc-inventory/internal/classify"
	"github.com/FrankMwangi8118/pqc-inventory/rules"
)

func yamlFS(content string) fstest.MapFS {
	return fstest.MapFS{"x.yaml": {Data: []byte(content)}}
}

func TestBuiltInRules(t *testing.T) {
	rs, err := Load(rules.FS)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs.Rules {
		if r.What == "" {
			t.Errorf("%s has no description", r.ID)
		}
		if r.Algorithm != "" {
			if _, ok := classify.Identify(classify.Ref{Name: r.Algorithm}); !ok {
				t.Errorf("%s names an algorithm the classifier doesn't know: %s", r.ID, r.Algorithm)
			}
		}
	}
}

// A new language needs no Go code.
func TestUserRules(t *testing.T) {
	rs, err := Load(rules.FS, yamlFS(`
languages:
  rust: { extensions: [.rs], comments: ["//"] }
rules:
  - { id: rust-rsa, languages: [rust], pattern: 'RsaPrivateKey::new', algorithm: RSA, what: key generation }
  - { id: go-hash, disabled: true }
  - { id: go-aes, languages: [go], pattern: 'mycrypto\.', algorithm: AES-256, what: in-house }
libraries:
  - { ecosystem: go, name: example.test/crypto, what: in-house }
`))
	if err != nil {
		t.Fatal(err)
	}
	if rs.LanguageOf("main.rs") != "rust" {
		t.Error("new language not used")
	}
	ids := map[string]string{}
	for _, r := range append(rs.RulesFor("rust"), rs.RulesFor("go")...) {
		ids[r.ID] = r.Algorithm
	}
	if _, ok := ids["go-hash"]; ok {
		t.Error("disabled rule still there")
	}
	if ids["go-aes"] != "AES-256" || ids["rust-rsa"] != "RSA" {
		t.Errorf("got %v", ids)
	}
	if _, ok := rs.Library("go", "example.test/crypto"); !ok {
		t.Error("new library not used")
	}
}

func TestLanguageOf(t *testing.T) {
	rs, err := Load(rules.FS)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"a.go": "go", "A.JAVA": "java", "Dockerfile": "shell", "Dockerfile.prod": "shell",
		".env": "config", "sshd_config": "config", "a.txt": "", "README": "", "go": "",
	} {
		if got := rs.LanguageOf(name); got != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
}

func TestLoadRejectsMistakes(t *testing.T) {
	const lang = "languages: { go: { extensions: [.go] } }\nrules:\n"
	for rule, want := range map[string]string{
		"- { languages: [go], pattern: x, algorithm: RSA }":                                "needs an id",
		"- { id: a, pattern: x, algorithm: RSA }":                                          "at least one language",
		"- { id: a, languages: [cobol], pattern: x, algorithm: RSA }":                      "unknown language",
		"- { id: a, languages: [go], pattern: x }":                                         "exactly one",
		"- { id: a, languages: [go], pattern: x, algorithm: RSA, algorithm_group: 1 }":     "exactly one",
		"- { id: a, languages: [go], algorithm: RSA }":                                     "needs a pattern",
		"- { id: a, languages: [go], pattern: '(', algorithm: RSA }":                       "missing closing",
		"- { id: a, languages: [go], pattern: 'x*', algorithm: RSA }":                      "empty text",
		"- { id: a, languages: [go], pattern: x, algorithm_group: 1 }":                     "no group 1",
		"- { id: a, languages: [go], pattern: x, algorithm: RSA, key_size_from: 'y' }":     "exactly one group",
		"- { id: a, languages: [go], pattern: x, algorithm: RSA, usage: fun }":             "unknown usage",
		"- { id: a, languages: [go], patern: x, algorithm: RSA }":                          "patern",
		"- { id: a, languages: [go], pattern: x, algorithm: RSA }\n- { id: a }":            "already in",
		"- { id: a, languages: [go], pattern: x, algorithm: RSA }\nlibraries: [{name: b}]": "ecosystem",
	} {
		if _, err := Load(yamlFS(lang + rule)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", rule, err, want)
		}
	}
	if _, err := Load(fstest.MapFS{}); err == nil {
		t.Error("an empty folder should be an error")
	}
}
