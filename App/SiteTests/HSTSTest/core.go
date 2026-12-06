// Package HSTSTest implements the HSTS Header Analysis security test.
// See README.md for what it checks, how it grades and what it reports.
package HSTSTest

import (
	"Engine-AntiGinx/App/SiteTests"
	"strconv"
	"strings"
)

// check wires this test's analysis stages into the shared single-header test shape.
var check = SiteTests.HeaderTest[HSTSAnalysis]{
	Name:               TestName,
	Header:             "Strict-Transport-Security",
	MissingLevel:       SiteTests.Low,
	MissingDescription: missingDescription,
	Certainty:          Certainty,
	Analyze:            analyzeHSTSHeader,
	Evaluate:           evaluateHSTSThreatLevel,
	Describe:           generateHSTSDescription,
}

// New creates a new ResponseTest that analyzes HTTP Strict Transport Security (HSTS) header
// configuration.
func New() *SiteTests.ResponseTest {
	return &SiteTests.ResponseTest{
		Id:          TestId,
		Name:        TestName,
		Description: TestDescription,
		Category:    TestCategory,
		RunTest:     runTest,
	}
}

// runTest grades the header, except that a browser ignores one received over plain HTTP (RFC 6797
// section 8.1): only a page served over HTTPS can turn HSTS on, so a header on an HTTP page
// protects nothing however it is configured.
func runTest(params SiteTests.ResponseTestParams) SiteTests.TestResult {
	result := check.Run(params)
	analysis, present := result.Metadata.(HSTSAnalysis)
	request := params.Response.Request
	if !present || request == nil || request.URL == nil || request.URL.Scheme != "http" {
		return result
	}
	analysis.IgnoredOverHTTP = true
	result.Metadata = analysis
	result.Certainty = 100
	result.ThreatLevel = SiteTests.Low
	result.Description = ignoredOverHTTPDescription
	return result
}

// HSTSAnalysis is what the Strict-Transport-Security header declares, reported as the
// result's metadata.
// Fields are in the alphabetical order of their JSON names, the order the metadata map this
// replaced was serialized in, so reports keep the same shape.
type HSTSAnalysis struct {
	Directives          []string `json:"directives"`           // The optional directives present, in canonical spelling
	DuplicateDirectives []string `json:"duplicate_directives"` // Directives given more than once, which make browsers ignore the header
	IgnoredOverHTTP     bool     `json:"ignored_over_http"`    // The header came over plain HTTP, where browsers ignore it
	IncludeSubdomains   bool     `json:"include_subdomains"`   // Whether includeSubDomains is set
	MaxAge              int      `json:"max_age"`              // The max-age in seconds, 0 when missing or invalid
	Preload             bool     `json:"preload"`              // Whether preload is set
}

// analyzeHSTSHeader parses the Strict-Transport-Security header the way RFC 6797 section 6.1
// defines it: directives separated by semicolons, names compared case-insensitively, a value
// that may be quoted, and every directive at most once.
func analyzeHSTSHeader(hstsHeader string) HSTSAnalysis {
	metadata := HSTSAnalysis{Directives: []string{}, DuplicateDirectives: []string{}}

	seen := map[string]bool{}
	for _, directive := range SiteTests.SplitHeaderList(hstsHeader, ";") {
		name, value, _ := strings.Cut(directive, "=")
		name = strings.ToLower(strings.TrimSpace(name))
		if seen[name] {
			metadata.DuplicateDirectives = append(metadata.DuplicateDirectives, name)
			continue
		}
		seen[name] = true

		switch name {
		case "max-age":
			metadata.MaxAge = parseMaxAge(value)
		case "includesubdomains":
			metadata.IncludeSubdomains = true
			metadata.Directives = append(metadata.Directives, "includeSubDomains")
		case "preload":
			metadata.Preload = true
			metadata.Directives = append(metadata.Directives, "preload")
		}
	}
	return metadata
}

// parseMaxAge reads a max-age value, plain or quoted, returning 0 when it is not a positive
// number of seconds.
func parseMaxAge(value string) int {
	value = strings.Trim(strings.TrimSpace(value), `"`)
	if maxAge, err := strconv.Atoi(value); err == nil && maxAge > 0 {
		return maxAge
	}
	return 0
}

// evaluateHSTSThreatLevel determines the security threat level based on HSTS configuration
// quality.
func evaluateHSTSThreatLevel(metadata HSTSAnalysis) SiteTests.ThreatLevel {
	// A header repeating a directive is invalid, and browsers ignore it entirely
	if len(metadata.DuplicateDirectives) > 0 {
		return SiteTests.Low
	}

	maxAge := metadata.MaxAge
	includeSubdomains := metadata.IncludeSubdomains
	preload := metadata.Preload

	oneYear := 60 * 60 * 24 * 365
	sixMonths := 60 * 60 * 24 * 30 * 6

	// Excellent configuration
	if maxAge >= oneYear && includeSubdomains && preload {
		return SiteTests.None
	}

	// Good configuration
	if maxAge >= oneYear && includeSubdomains {
		return SiteTests.Info
	}

	// Acceptable configuration
	if maxAge >= sixMonths {
		return SiteTests.Info
	}

	// Weak, invalid or missing max-age: the header gives little or no protection, a missing
	// defence-in-depth layer (ZAP 10035)
	return SiteTests.Low
}

// generateHSTSDescription creates a human-readable description of the HSTS configuration
// analysis including the configuration details and security assessment.
func generateHSTSDescription(metadata HSTSAnalysis) string {
	maxAge := metadata.MaxAge
	includeSubdomains := metadata.IncludeSubdomains
	preload := metadata.Preload
	directives := metadata.Directives

	if len(metadata.DuplicateDirectives) > 0 {
		return "HSTS header repeats the " + strings.Join(metadata.DuplicateDirectives, ", ") + " directive, which makes it invalid, so browsers ignore it"
	}
	if maxAge == 0 {
		return "HSTS header present but missing or invalid max-age directive"
	}

	ageDescription := SiteTests.FormatDuration(maxAge) + " max-age"

	description := "HSTS header configured with " + ageDescription

	if len(directives) > 0 {
		description += " and includes: " + strings.Join(directives, ", ")
	}

	oneYear := 60 * 60 * 24 * 365
	sixMonths := 60 * 60 * 24 * 30 * 6

	if includeSubdomains && preload && maxAge >= oneYear {
		description += " - Excellent security configuration"
	} else if includeSubdomains && maxAge >= oneYear {
		description += " - Good security configuration"
	} else if maxAge >= sixMonths {
		description += " - Acceptable security configuration"
	} else {
		description += " - Weak security configuration, consider increasing max-age"
	}

	return description
}
