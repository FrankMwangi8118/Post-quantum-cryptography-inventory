package deps

import (
	"fmt"
	"path/filepath"
	"slices"
	"testing"

	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
	"github.com/FrankMwangi8118/pqc-inventory/internal/ruleset"
	"github.com/FrankMwangi8118/pqc-inventory/rules"
)

func TestSampleProject(t *testing.T) {
	rs, err := ruleset.Load(rules.FS)
	if err != nil {
		t.Fatal(err)
	}
	found, err := Scanner{Rules: rs}.Scan(t.Context(), model.Target{Value: "../../../testdata/repo"})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range found {
		s := fmt.Sprintf("%s:%d %s %s", filepath.Base(f.Location.Asset), f.Location.Line, f.Library.Name, f.Library.Version)
		if f.Library.NeedsUpgrade != "" {
			s += " -> " + f.Library.NeedsUpgrade
		}
		got = append(got, s)
	}
	slices.Sort(got)
	want := []string{
		"build.gradle:3 org.bouncycastle:bcprov-jdk18on 1.80",
		"build.gradle:4 com.auth0:java-jwt 4.4.0",
		"go.mod:10 golang.org/x/crypto v0.31.0",
		"go.mod:3 go 1.22 -> 1.24",
		"go.mod:9 github.com/golang-jwt/jwt/v5 v5.2.1",
		"package.json:5 jsonwebtoken ^9.0.2",
		"package.json:7 @noble/curves 1.4.0",
		"pom.xml:10 io.jsonwebtoken:jjwt-api ",
		"pom.xml:4 org.bouncycastle:bcprov-jdk18on 1.70 -> 1.79",
		"pyproject.toml:10 paramiko ^3.4",
		"pyproject.toml:11 pynacl 1.5.0",
		"pyproject.toml:4 pycryptodome >=3.20",
		"requirements.txt:3 cryptography 42.0.5",
		"requirements.txt:4 pyjwt >=2.8",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got:\n%q\nwant:\n%q", got, want)
	}
}

func TestOlder(t *testing.T) {
	for _, tt := range []struct {
		version string
		want    bool
	}{
		{"1.70", true}, {"1.78.1", true}, {"v1.78.0-rc1", true}, {"1.78.Final", true},
		{"1.79", false}, {"1.79.0", false}, {"1.80", false}, {"2", false},
		{"^1.70", false}, {">=1.70", false}, {"", false}, {"${bc}", false}, {"latest", false},
	} {
		if got := older(tt.version, "1.79"); got != tt.want {
			t.Errorf("older(%q) = %v", tt.version, got)
		}
	}
}

func TestBrokenManifests(_ *testing.T) {
	for _, name := range []string{"go.mod", "pom.xml", "build.gradle", "package.json", "pyproject.toml", "requirements.txt"} {
		_, parse := manifest(name)
		for _, data := range []string{"", "{", "<a><dependency>", "</dependency>", "\x00\xff", "[", `"`} {
			parse([]byte(data)) // must not panic
		}
	}
}
