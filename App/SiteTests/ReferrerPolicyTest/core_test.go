package ReferrerPolicyTest

import (
	"Engine-AntiGinx/App/SiteTests"
	"net/http"
	"strings"
	"testing"
)

// run grades a response carrying the given Referrer-Policy value, or none when it is empty.
func run(value string) SiteTests.TestResult {
	header := http.Header{}
	if value != "" {
		header.Set("Referrer-Policy", value)
	}
	return New().RunTest(SiteTests.ResponseTestParams{Response: &http.Response{Header: header}})
}

func TestReferrerPolicyGrading(t *testing.T) {
	cases := []struct {
		value    string
		want     SiteTests.ThreatLevel
		contains string
	}{
		{"", SiteTests.Info, "Missing Referrer-Policy header"},
		{"no-referrer", SiteTests.None, "excellent privacy protection"},
		{"strict-origin", SiteTests.None, "strong privacy protection"},
		{"strict-origin-when-cross-origin", SiteTests.None, "W3C recommended"},
		{"origin", SiteTests.Info, "basic privacy protection"},
		{"origin-when-cross-origin", SiteTests.Info, "good balance"},
		{"same-origin", SiteTests.None, "strong privacy protection"},
		{"no-referrer-when-downgrade", SiteTests.Low, "weak privacy protection"},
		{"unsafe-url", SiteTests.Low, "WARNING: Contains 'unsafe-url'"},
		{"bogus", SiteTests.Info, "Invalid Referrer-Policy values detected: bogus."},
		{"bogus, Weird", SiteTests.Info, "Invalid Referrer-Policy values detected: bogus, Weird."},
		{"no-referrer, unsafe-url", SiteTests.Low, "'unsafe-url' (no-referrer, unsafe-url)"},
		{"origin, same-origin, strict-origin", SiteTests.None, "Consider simplifying"},
		{",", SiteTests.Info, "No valid Referrer-Policy found"},
		// unsafe-url before a policy the browser recognises is never applied
		{"unsafe-url, no-referrer", SiteTests.None, "configured with 'no-referrer' (unsafe-url, no-referrer)"},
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

// Header lines form one list: the browser applies the last policy across all of them.
func TestReferrerPolicyAcrossHeaderLines(t *testing.T) {
	header := http.Header{}
	header.Add("Referrer-Policy", "no-referrer")
	header.Add("Referrer-Policy", "unsafe-url")
	result := New().RunTest(SiteTests.ResponseTestParams{Response: &http.Response{Header: header}})
	if result.ThreatLevel != SiteTests.Low || !strings.Contains(result.Description, "configured with 'unsafe-url'") {
		t.Errorf("two header lines graded %v: %q", result.ThreatLevel, result.Description)
	}
}

func TestUnsafeURLNotAppliedIsNotWarned(t *testing.T) {
	if result := run("unsafe-url, no-referrer"); strings.Contains(result.Description, "WARNING") {
		t.Errorf("warns about a policy the browser does not apply: %q", result.Description)
	}
}

func TestMissingHeaderIsCertain(t *testing.T) {
	result := run("")
	if result.Certainty != 100 || result.Metadata != nil || result.Name != TestName {
		t.Errorf("absent header gave %+v", result)
	}
	if present := run("no-referrer"); present.Certainty != Certainty {
		t.Errorf("present header reported certainty %d, want %d", present.Certainty, Certainty)
	}
}
