package cbom

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// schemas validates against the official schemas in testdata. It covers the
// parts of JSON Schema draft 7 they use and fails on anything else, so a
// keyword can't be skipped by accident.
type schemas map[string]any

func loadSchemas(t *testing.T) schemas {
	t.Helper()
	s := schemas{}
	for _, name := range []string{"bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"} {
		data, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		var v any
		if err := json.Unmarshal(data, &v); err != nil {
			t.Fatal(err)
		}
		s[name] = v
	}
	return s
}

var annotations = []string{
	"$schema", "$id", "$comment", "title", "description", "examples", "default", "deprecated",
	"meta:enum", "definitions", "format", "then", "additionalItems",
}

// check returns what's wrong with v at path at.
func (s schemas) check(file string, schema, v any, at string) []string {
	rules, ok := schema.(map[string]any)
	if !ok {
		if schema == false {
			return []string{at + ": not allowed"}
		}
		return nil
	}
	if ref, ok := rules["$ref"].(string); ok { // in draft 7 it replaces its siblings
		name, pointer, _ := strings.Cut(ref, "#")
		if name != "" {
			file = path.Base(name)
		}
		target, ok := s[file]
		if !ok {
			return []string{at + ": unknown schema " + ref}
		}
		for part := range strings.SplitSeq(strings.Trim(pointer, "/"), "/") {
			if part != "" {
				if target = target.(map[string]any)[part]; target == nil {
					return []string{at + ": broken reference " + ref}
				}
			}
		}
		return s.check(file, target, v, at)
	}

	var bad []string
	fail := func(format string, args ...any) { bad = append(bad, at+": "+fmt.Sprintf(format, args...)) }
	object, _ := v.(map[string]any)
	array, _ := v.([]any)
	text, isText := v.(string)
	number, isNumber := v.(float64)
	properties, _ := rules["properties"].(map[string]any)

	for keyword, rule := range rules {
		switch keyword {
		case "type":
			names, many := rule.([]any)
			if !many {
				names = []any{rule}
			}
			if !slices.ContainsFunc(names, func(n any) bool { return isType(v, n.(string)) }) {
				fail("want type %v", rule)
			}
		case "enum":
			if !slices.ContainsFunc(rule.([]any), func(e any) bool { return reflect.DeepEqual(e, v) }) {
				fail("%v isn't an allowed value", v)
			}
		case "const":
			if !reflect.DeepEqual(rule, v) {
				fail("want %v", rule)
			}
		case "required":
			for _, name := range rule.([]any) {
				if _, has := object[name.(string)]; object != nil && !has {
					fail("%v is missing", name)
				}
			}
		case "properties":
			for name, p := range properties {
				if value, has := object[name]; has {
					bad = append(bad, s.check(file, p, value, at+"/"+name)...)
				}
			}
		case "additionalProperties":
			for name, value := range object {
				if _, known := properties[name]; !known {
					bad = append(bad, s.check(file, rule, value, at+"/"+name)...)
				}
			}
		case "items":
			list, perItem := rule.([]any)
			for i, item := range array {
				if perItem {
					if i < len(list) {
						bad = append(bad, s.check(file, list[i], item, fmt.Sprintf("%s/%d", at, i))...)
					}
					continue
				}
				bad = append(bad, s.check(file, rule, item, fmt.Sprintf("%s/%d", at, i))...)
			}
		case "uniqueItems":
			for i := range array {
				for j := range i {
					if rule == true && reflect.DeepEqual(array[i], array[j]) {
						fail("items %d and %d are the same", j, i)
					}
				}
			}
		case "minItems":
			if array != nil && float64(len(array)) < rule.(float64) {
				fail("too few items")
			}
		case "maxItems":
			if float64(len(array)) > rule.(float64) {
				fail("too many items")
			}
		case "pattern":
			if isText && !regexp.MustCompile(rule.(string)).MatchString(text) {
				fail("%q doesn't match %v", text, rule)
			}
		case "minLength":
			if isText && float64(utf8.RuneCountInString(text)) < rule.(float64) {
				fail("too short")
			}
		case "maxLength":
			if isText && float64(utf8.RuneCountInString(text)) > rule.(float64) {
				fail("too long")
			}
		case "minimum":
			if isNumber && number < rule.(float64) {
				fail("too small")
			}
		case "maximum":
			if isNumber && number > rule.(float64) {
				fail("too big")
			}
		case "oneOf", "anyOf", "allOf":
			options, passed := rule.([]any), 0
			var why []string
			for _, o := range options {
				if b := s.check(file, o, v, at); len(b) == 0 {
					passed++
				} else {
					why = append(why, b...)
				}
			}
			if passed == 0 || keyword == "allOf" && passed < len(options) || keyword == "oneOf" && passed != 1 {
				fail("%s: %d of %d match %v", keyword, passed, len(options), why)
			}
		case "if":
			if len(s.check(file, rule, v, at)) == 0 {
				bad = append(bad, s.check(file, rules["then"], v, at)...)
			}
		default:
			if !slices.Contains(annotations, keyword) {
				fail("the test doesn't support the schema keyword %q", keyword)
			}
		}
	}
	return bad
}

func isType(v any, name string) bool {
	switch v := v.(type) {
	case map[string]any:
		return name == "object"
	case []any:
		return name == "array"
	case string:
		return name == "string"
	case bool:
		return name == "boolean"
	case float64:
		return name == "number" || name == "integer" && v == float64(int64(v))
	}
	return name == "null"
}
