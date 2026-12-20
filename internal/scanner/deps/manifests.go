package deps

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"regexp"
	"strings"

	"github.com/FrankMwangi8118/pqc-inventory/internal/scanner"
)

type dependency struct {
	name, version string
	line          int
}

// manifest returns how to read a file, or nil if it isn't a manifest. These
// readers are forgiving: they pull out names and versions, and leave checking
// the file to the tools that own it.
func manifest(name string) (ecosystem string, parse func([]byte) []dependency) {
	switch {
	case name == "go.mod":
		return "go", goMod
	case name == "pom.xml":
		return "maven", pom
	case name == "build.gradle", name == "build.gradle.kts":
		return "maven", gradle
	case name == "package.json":
		return "npm", packageJSON
	case name == "pyproject.toml":
		return "pypi", pyproject
	case strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt"):
		return "pypi", requirements
	}
	return "", nil
}

// eachLine matches re against every line and passes on its first two groups.
func eachLine(data []byte, re *regexp.Regexp, comment string, normal func(string) string) []dependency {
	var ds []dependency
	n := 0
	for line := range strings.Lines(string(data)) {
		n++
		if strings.HasPrefix(strings.TrimSpace(line), comment) {
			continue
		}
		for _, m := range re.FindAllStringSubmatch(strings.TrimRight(line, "\r\n"), -1) {
			ds = append(ds, dependency{normal(m[1]), strings.TrimSpace(m[2]), n})
		}
	}
	return ds
}

func same(s string) string { return s }

var (
	goRequire   = regexp.MustCompile(`^\s*(?:require\s+)?([\w.-]+\.[\w-]+/\S+)\s+(v\d\S*)\s*(?://.*)?$`)
	goDirective = regexp.MustCompile(`^(go)\s+(\d+\.\d+(?:\.\d+)?)`)
)

// goMod also reports the go directive, as "go": it decides which TLS defaults
// the program gets, the post-quantum hybrid among them.
func goMod(data []byte) []dependency {
	return append(eachLine(data, goDirective, "//", same), eachLine(data, goRequire, "//", same)...)
}

var gradleCoordinate = regexp.MustCompile(`["']([\w.-]+:[\w.-]+)(?::([\w.+-]+))?["'@:]`)

func gradle(data []byte) []dependency { return eachLine(data, gradleCoordinate, "//", same) }

var requirement = regexp.MustCompile(`^\s*([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*([=~<>!][^;#\\]*)?`)

func requirements(data []byte) []dependency { return exact(eachLine(data, requirement, "#", pypiName)) }

// pypiName applies the index's own rule: case, "-", "_" and "." don't matter.
func pypiName(s string) string {
	return regexp.MustCompile(`[-_.]+`).ReplaceAllString(strings.ToLower(s), "-")
}

// exact turns "==1.2" into "1.2" and leaves ranges alone.
func exact(ds []dependency) []dependency {
	for i, d := range ds {
		if v, ok := strings.CutPrefix(d.version, "=="); ok && !strings.Contains(v, ",") {
			ds[i].version = strings.TrimSpace(v)
		}
	}
	return ds
}

var (
	tomlString = regexp.MustCompile(`["']([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*([=~<>!][^"';]*)?[^"']*["']`)
	tomlScalar = regexp.MustCompile(`^\s*[\w-]+\s*=\s*["']`)
	tomlKey    = regexp.MustCompile(`^\s*["']?([A-Za-z0-9][\w.-]*)["']?\s*=\s*(?:\{.*?version\s*=\s*)?["']?([^"'},]*)`)
)

// pyproject reads both styles: PEP 621 lists of strings, and Poetry tables
// with one dependency per key.
func pyproject(data []byte) []dependency {
	var ds []dependency
	poetry := false
	n := 0
	for line := range strings.Lines(string(data)) {
		n++
		text := strings.TrimSpace(line)
		if strings.HasPrefix(text, "#") {
			continue
		}
		if strings.HasPrefix(text, "[") && strings.HasSuffix(text, "]") && !strings.ContainsAny(text, `"'`) {
			poetry = strings.HasPrefix(text, "[tool.poetry") && strings.HasSuffix(text, "dependencies]")
			continue
		}
		re := tomlString
		if poetry {
			re = tomlKey
		} else if tomlScalar.MatchString(line) {
			continue // name = "rsa" is the project's own name
		}
		for _, m := range re.FindAllStringSubmatch(line, -1) {
			ds = append(ds, dependency{pypiName(m[1]), strings.TrimSpace(m[2]), n})
		}
	}
	return exact(ds)
}

func packageJSON(data []byte) []dependency {
	var pkg struct {
		Dependencies, DevDependencies, PeerDependencies, OptionalDependencies map[string]string
	}
	if json.Unmarshal(data, &pkg) != nil {
		return nil
	}
	var ds []dependency
	for _, group := range []map[string]string{pkg.Dependencies, pkg.DevDependencies, pkg.PeerDependencies, pkg.OptionalDependencies} {
		for name, version := range group {
			line := 0
			entry := regexp.MustCompile(regexp.QuoteMeta(`"`+name+`"`) + `\s*:\s*` + regexp.QuoteMeta(`"`+version+`"`))
			if at := entry.FindIndex(data); at != nil {
				line = scanner.LineAt(data, at[0])
			}
			ds = append(ds, dependency{name, version, line})
		}
	}
	return ds
}

var pomVariable = regexp.MustCompile(`\$\{([^}]+)\}`)

// pom reads dependencies wherever they are, plugins' own included, and fills
// in versions set as properties in the same file.
func pom(data []byte) []dependency {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = false
	var ds []dependency
	var stack []string
	var current *dependency
	var group, artifact string
	properties := map[string]string{}
	for {
		token, err := dec.Token()
		if err != nil { // the end, or XML too broken to go on
			break
		}
		switch t := token.(type) {
		case xml.StartElement:
			stack = append(stack, t.Name.Local)
			if t.Name.Local == "dependency" {
				line, _ := dec.InputPos()
				current = &dependency{line: line}
				group, artifact = "", ""
			}
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			if t.Name.Local == "dependency" && current != nil {
				current.name = group + ":" + artifact
				ds = append(ds, *current)
				current = nil
			}
		case xml.CharData:
			text := strings.TrimSpace(string(t))
			if text == "" || len(stack) < 2 {
				continue
			}
			parent, name := stack[len(stack)-2], stack[len(stack)-1]
			switch {
			case parent == "properties":
				properties[name] = text
			case parent == "dependency" && current != nil && name == "groupId":
				group = text
			case parent == "dependency" && current != nil && name == "artifactId":
				artifact = text
			case parent == "dependency" && current != nil && name == "version":
				current.version = text
			}
		}
	}
	for i := range ds {
		ds[i].version = pomVariable.ReplaceAllStringFunc(ds[i].version, func(v string) string {
			if value, ok := properties[v[2:len(v)-1]]; ok {
				return value
			}
			return v
		})
	}
	return ds
}
