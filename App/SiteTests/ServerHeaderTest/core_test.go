package ServerHeaderTest

import (
	"Engine-AntiGinx/App/CVE"
	"Engine-AntiGinx/App/SiteTests"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// offline replaces the NVD lookup for the duration of a test with a fixed CVSS rating of the
// most severe CVE per technology, so no test reaches the network. A technology without a
// rating has no CVE on record.
func offline(t *testing.T, ratings map[string]string) {
	original := lookupRelease
	lookupRelease = func(technology string, version string) (*CVE.VulnerabilityAssessment, error) {
		assessment := &CVE.VulnerabilityAssessment{Technology: technology, Version: version, RiskLevel: CVE.SeverityNone}
		if rating, rated := ratings[technology]; rated {
			assessment.CVECount = 1
			assessment.MaxSeverity = rating
			assessment.RiskLevel = rating
			assessment.CVEs = []CVE.CVEResult{{ID: "CVE-2099-0001", Severity: rating}}
		}
		return assessment, nil
	}
	t.Cleanup(func() { lookupRelease = original })
}

// run grades a response carrying the given headers.
func run(headers map[string]string) SiteTests.TestResult {
	header := http.Header{}
	for name, value := range headers {
		header.Set(name, value)
	}
	return New().RunTest(SiteTests.ResponseTestParams{Response: &http.Response{Header: header}})
}

func TestNoDisclosure(t *testing.T) {
	offline(t, nil)
	result := run(nil)
	if result.ThreatLevel != SiteTests.None || !strings.Contains(result.Description, "No server technology information") {
		t.Errorf("clean response gave %v: %q", result.ThreatLevel, result.Description)
	}
}

func TestBaseLevelFollowsExposureCount(t *testing.T) {
	offline(t, nil)
	cases := []struct {
		headers map[string]string
		want    SiteTests.ThreatLevel
	}{
		{map[string]string{"X-Cache": "HIT"}, SiteTests.Info},
		{map[string]string{"X-Cache": "HIT", "X-Served-By": "cache-1", "X-Framework": "custom"}, SiteTests.Low},
		{map[string]string{"X-Cache": "HIT", "X-Served-By": "a", "X-Framework": "b", "X-Varnish": "1", "X-Runtime": "0.1"}, SiteTests.Medium},
	}
	for _, c := range cases {
		if got := run(c.headers).ThreatLevel; got != c.want {
			t.Errorf("%d exposed headers graded %v, want %v", len(c.headers), got, c.want)
		}
	}
}

// Naming a widely used server is not graded for its reputation: without a CVE affecting the
// disclosed release, a release number is a Low disclosure and a bare name only Info.
func TestServerNameIsNotGradedByReputation(t *testing.T) {
	offline(t, nil)
	if got := run(map[string]string{"Server": "nginx/1.18.0"}).ThreatLevel; got != SiteTests.Low {
		t.Errorf("nginx release disclosure graded %v, want Low", got)
	}
	if got := run(map[string]string{"Server": "nginx"}).ThreatLevel; got != SiteTests.Info {
		t.Errorf("bare nginx name graded %v, want Info", got)
	}
}

func TestCVEGradeRaisesLevel(t *testing.T) {
	offline(t, map[string]string{"PHP": CVE.SeverityCritical})
	if got := run(map[string]string{"X-Powered-By": "PHP/7.2.1"}).ThreatLevel; got != SiteTests.Critical {
		t.Errorf("PHP with critical CVEs graded %v, want Critical", got)
	}
}

// A header sent twice is read in full: Plesk sends its own X-Powered-By after PHP's.
func TestRepeatedHeaderIsReadInFull(t *testing.T) {
	offline(t, nil)
	header := http.Header{}
	header.Add("X-Powered-By", "PHP/8.1.2")
	header.Add("X-Powered-By", "PleskLin")
	result := New().RunTest(SiteTests.ResponseTestParams{Response: &http.Response{Header: header}})
	analysis := result.Metadata.(*ServerHeaderAnalysis)
	if !slices.Equal(analysis.Technologies, []string{"PHP", "Plesk"}) {
		t.Errorf("technologies %v, want both X-Powered-By values read", analysis.Technologies)
	}
	if analysis.HeaderDetails["X-Powered-By"] != "PHP/8.1.2, PleskLin" || analysis.TotalExposures != 1 {
		t.Errorf("header details %v with %d exposures, want one header holding both values",
			analysis.HeaderDetails, analysis.TotalExposures)
	}
}

// Tomcat's connector banner is not an Apache HTTP Server release, so it is not looked up as
// one, and the NVD is asked about the upstream release, not the distribution's package.
func TestOnlyTheDisclosedReleaseIsLookedUp(t *testing.T) {
	asked := []string{}
	original := lookupRelease
	lookupRelease = func(technology string, version string) (*CVE.VulnerabilityAssessment, error) {
		asked = append(asked, technology+" "+version)
		return &CVE.VulnerabilityAssessment{Technology: technology, Version: version, RiskLevel: CVE.SeverityNone}, nil
	}
	t.Cleanup(func() { lookupRelease = original })

	run(map[string]string{"Server": "Apache-Coyote/1.1", "X-Powered-By": "PHP/7.4.3-4ubuntu2.19"})
	if !slices.Equal(asked, []string{"PHP 7.4.3"}) {
		t.Errorf("NVD asked about %v, want only PHP 7.4.3", asked)
	}
	run(map[string]string{"Server": "Apache mod_fcgid/2.3.9"})
	if len(asked) != 1 {
		t.Errorf("NVD asked about %v, a mod_fcgid version is not an Apache release", asked[1:])
	}
}

func TestDescriptionCountsHeaders(t *testing.T) {
	offline(t, nil)
	result := run(map[string]string{"Server": "nginx/1.18.0", "X-Powered-By": "PHP/8.1", "X-Cache": "HIT"})
	if !strings.HasPrefix(result.Description, "3 headers expose server information") {
		t.Errorf("description %q does not start with the header count", result.Description)
	}
	if !strings.Contains(result.Description, "Detected technologies: Nginx, PHP") {
		t.Errorf("description %q lacks the technologies in header order", result.Description)
	}
}

func TestMetadataIsOrderedAndSerializes(t *testing.T) {
	offline(t, nil)
	result := run(map[string]string{"X-Cache": "HIT", "Server": "Apache/2.4.1", "X-Powered-By": "PHP/8.1"})
	analysis := result.Metadata.(*ServerHeaderAnalysis)
	if !slices.Equal(analysis.ExposedHeaders, []string{"Server", "X-Powered-By", "X-Cache"}) {
		t.Errorf("exposed headers %v, want them in read order", analysis.ExposedHeaders)
	}
	if analysis.TechnologyStack["Apache"] != "2.4.1" {
		t.Errorf("technology stack %v lacks the Apache version", analysis.TechnologyStack)
	}

	encoded, err := json.Marshal(result.Metadata)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"exposed_headers":["Server"`, `"total_exposures":3`, `"technology_stack":{`, `"header_details":{`} {
		if !strings.Contains(string(encoded), key) {
			t.Errorf("metadata %s lacks %s", encoded, key)
		}
	}
}
