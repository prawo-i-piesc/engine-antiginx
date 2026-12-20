// Package modules holds the stage implementations of the Server Technology Disclosure Analysis test.
// It is used by its own core.go and nothing else.
package modules

import (
	"regexp"
	"strings"
)

// Signature recognises one technology by a substring of a header's value.
type Signature struct {
	Keyword      string
	Technology   string
	VersionToken string
}

// DirectHeader describes a header whose mere presence names a technology, with no substring
// matching involved.
type DirectHeader struct {
	Technology     string
	ValueIsVersion bool
}

// TechnologyDetector recognises the technologies a set of headers discloses.
type TechnologyDetector struct {
	Signatures    map[string][]Signature
	DirectHeaders map[string]DirectHeader
}

// Detect reports every technology a single header discloses, mapped to the version it
// revealed, which is empty when the header names the technology without versioning it. A
// keyword that only occurs inside a longer keyword that also matched does not count, so
// "Apache-Coyote" names Tomcat's connector, not the Apache HTTP Server.
func (d TechnologyDetector) Detect(headerName string, headerValue string) map[string]string {
	technologies := make(map[string]string)
	name := strings.ToLower(headerName)
	valueLower := asciiLower(headerValue)

	signatures := d.Signatures[name]
	spans := make([][][2]int, len(signatures))
	for i, signature := range signatures {
		spans[i] = occurrences(valueLower, signature.Keyword)
	}
	for i, signature := range signatures {
		if !standsAlone(spans, i) {
			continue
		}
		version := ""
		if signature.VersionToken != "" {
			version = ExtractVersion(headerValue, signature.VersionToken)
		}
		if previous, seen := technologies[signature.Technology]; !seen || previous == "" {
			technologies[signature.Technology] = version
		}
	}

	if direct, present := d.DirectHeaders[name]; present {
		value := ""
		if direct.ValueIsVersion {
			value = headerValue
		}
		technologies[direct.Technology] = value
	}

	return technologies
}

// occurrences lists the byte spans at which keyword occurs in value.
func occurrences(value string, keyword string) [][2]int {
	spans := [][2]int{}
	for offset := 0; offset <= len(value); {
		index := strings.Index(value[offset:], keyword)
		if index == -1 {
			break
		}
		start := offset + index
		spans = append(spans, [2]int{start, start + len(keyword)})
		offset = start + 1
	}
	return spans
}

// standsAlone reports whether signature i occurs at least once outside every longer keyword
// occurrence of the other signatures.
func standsAlone(spans [][][2]int, i int) bool {
	for _, span := range spans[i] {
		covered := false
		for j, other := range spans {
			if j == i {
				continue
			}
			for _, outer := range other {
				if outer[1]-outer[0] > span[1]-span[0] && outer[0] <= span[0] && span[1] <= outer[1] {
					covered = true
				}
			}
		}
		if !covered {
			return true
		}
	}
	return false
}

// versionAfterToken is a release number placed directly after a product name: right after it,
// or after one "/", "-", "(" or space, optionally prefixed with "v". Only the dotted numeric
// part is kept, so a distribution's package revision ("7.4.3-4ubuntu2") or a build suffix
// ("9.4.z-SNAPSHOT") does not become part of the version NVD is asked about.
var versionAfterToken = regexp.MustCompile(`^[/( -]?[vV]?([0-9]+(?:\.[0-9]+)*)`)

// ExtractVersion returns the version that directly follows the technology's name in a header
// value, as in nginx/1.18.0, PHP-7.4.3, Apache v2.4.41 or IIS 10.0. A number further along
// belongs to something else ("Apache mod_fcgid/2.3.9" names no Apache release), so it is not
// taken.
func ExtractVersion(headerValue, technology string) string {
	if technology == "" {
		return ""
	}
	valueLower := asciiLower(headerValue)
	for _, span := range occurrences(valueLower, asciiLower(technology)) {
		if match := versionAfterToken.FindStringSubmatch(headerValue[span[1]:]); match != nil {
			return match[1]
		}
	}
	return ""
}

// asciiLower lowercases ASCII letters only, so byte offsets found in the result are valid in
// the original value; signature keywords are ASCII.
func asciiLower(value string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, value)
}
