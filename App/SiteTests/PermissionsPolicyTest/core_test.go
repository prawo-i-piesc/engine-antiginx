package PermissionsPolicyTest

import (
	"Engine-AntiGinx/App/SiteTests"
	"net/http"
	"strings"
	"testing"
)

// run grades a response carrying the given Permissions-Policy value, or none when it is empty.
func run(value string) SiteTests.TestResult {
	header := http.Header{}
	if value != "" {
		header.Set("Permissions-Policy", value)
	}
	return New().RunTest(SiteTests.ResponseTestParams{Response: &http.Response{Header: header}})
}

func TestPermissionsPolicyGrading(t *testing.T) {
	cases := []struct {
		value    string
		want     SiteTests.ThreatLevel
		contains string
	}{
		{"", SiteTests.Low, "Missing Permissions-Policy header"},
		{"camera=(), microphone=()", SiteTests.Low, "Properly restricts features: camera, microphone"},
		{"geolocation=*", SiteTests.Low, "Uses wildcards for features: geolocation"},
		{"camera=*, microphone=*, geolocation=*, usb=*", SiteTests.Low, "Allows dangerous features: camera, microphone, geolocation"},
		{`camera=(self), microphone=(self "https://widget.example"), payment=(), usb=(), fullscreen=(self)`, SiteTests.Low, "Allows dangerous features: microphone"},
		// The string "self" is not an origin, so the list grants nothing, like ()
		{`camera=("self"), microphone=(), geolocation=(), payment=(), usb=()`, SiteTests.None, "Properly restricts features: camera, microphone"},
		// The token none is no keyword: inside a list it is ignored, leaving (); as a whole
		// value it is not an allowlist and the directive is ignored
		{"camera=none, microphone=(none)", SiteTests.Low, "configured with 1 directives. Properly restricts features: microphone. Minimal policy"},
		// Parameters such as report-to do not change the allowlist
		{"camera=();report-to=main, microphone=(), geolocation=(), payment=(), usb=*;report-to=main", SiteTests.Low, "Allows dangerous features: usb"},
		{"camera=();report-to=main, microphone=(), geolocation=(), payment=(), usb=()", SiteTests.None, "configured with 5 directives"},
		// A repeated feature takes its last value
		{"camera=*, microphone=(), geolocation=(), payment=(), usb=(), camera=()", SiteTests.None, "Properly restricts features: camera, microphone"},
		{"camera=(), microphone=(), geolocation=(), payment=(), usb=(), camera=*", SiteTests.Low, "Allows dangerous features: camera"},
		// A wildcard inside an origin grants that origin's subdomains, not every origin
		{`camera=("https://*.example.com"), microphone=(), geolocation=()`, SiteTests.Low, "Allows dangerous features: camera"},
		// One syntax error, a trailing comma or an uppercase name voids the whole header
		{"camera=(), microphone 'none'", SiteTests.Low, "contains no valid directives"},
		{"camera=(), microphone=(), geolocation=(), payment=(),", SiteTests.Low, "contains no valid directives"},
		{"Camera=(), microphone=(), geolocation=()", SiteTests.Low, "contains no valid directives"},
		{"fullscreen=*, autoplay=(self https://a.com), x", SiteTests.Low, "Allows suspicious features: fullscreen"},
		{"camera=(), microphone=(), geolocation=(), payment=(), usb=(), magnetometer=()", SiteTests.None, "Excellent security configuration"},
		{"interest-cohort=()", SiteTests.Low, "configured with 1 directives"},
	}
	for _, c := range cases {
		result := run(c.value)
		if result.ThreatLevel != c.want {
			t.Errorf("%q graded %v, want %v", c.value, result.ThreatLevel, c.want)
		}
		if !strings.Contains(result.Description, c.contains) {
			t.Errorf("%q described as %q, want it to mention %q", c.value, result.Description, c.contains)
		}
	}
}

// Header lines are one structured field, joined with commas as the browser joins them.
func TestPermissionsPolicyAcrossHeaderLines(t *testing.T) {
	header := http.Header{}
	header.Add("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	header.Add("Permissions-Policy", "payment=(), usb=*")
	result := New().RunTest(SiteTests.ResponseTestParams{Response: &http.Response{Header: header}})
	if result.ThreatLevel != SiteTests.Low || !strings.Contains(result.Description, "5 directives") || !strings.Contains(result.Description, "Allows dangerous features: usb") {
		t.Errorf("two header lines graded %v: %q", result.ThreatLevel, result.Description)
	}
}

// Only the token * is a wildcard grant.
func TestWildcardIsTheToken(t *testing.T) {
	analysis := analyzePermissionsPolicyHeader(`camera=("https://*.example.com"), fullscreen=(self *)`)
	if len(analysis.WildcardFeatures) != 1 || analysis.WildcardFeatures[0] != "fullscreen" {
		t.Errorf("wildcard features %v, want only fullscreen", analysis.WildcardFeatures)
	}
}

func TestMissingHeaderIsCertain(t *testing.T) {
	result := run("")
	if result.Certainty != 100 || result.Metadata != nil || result.Name != TestName {
		t.Errorf("absent header gave %+v", result)
	}
	if present := run("camera=()"); present.Certainty != Certainty {
		t.Errorf("present header reported certainty %d, want %d", present.Certainty, Certainty)
	}
}
