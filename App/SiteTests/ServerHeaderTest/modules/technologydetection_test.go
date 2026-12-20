package modules

import (
	"maps"
	"testing"
)

var testDetector = TechnologyDetector{
	Signatures: map[string][]Signature{
		"server": {
			{Keyword: "apache", Technology: "Apache", VersionToken: "apache"},
			{Keyword: "apache-coyote", Technology: "Apache Tomcat"},
			{Keyword: "nginx", Technology: "Nginx", VersionToken: "nginx"},
		},
		"x-powered-by": {
			{Keyword: "php", Technology: "PHP", VersionToken: "php"},
		},
	},
}

// A version is the number that follows the product's name, and only its dotted numeric part:
// a number further along belongs to another product, and a distribution's package revision is
// not a release NVD knows.
func TestExtractVersionTakesOnlyTheNumberAfterTheName(t *testing.T) {
	cases := []struct{ value, token, want string }{
		{"nginx/1.18.0", "nginx", "1.18.0"},
		{"PHP-7.4.3", "php", "7.4.3"},
		{"Apache v2.4.41", "apache", "2.4.41"},
		{"Microsoft-IIS/10.0", "iis", "10.0"},
		{"IIS 10.0", "iis", "10.0"},
		{"nginx/1.18.0-ubuntu", "nginx", "1.18.0"},
		{"PHP/7.4.3-4ubuntu2.19", "php", "7.4.3"},
		{"Jetty(9.4.z-SNAPSHOT)", "jetty", "9.4"},
		{"Apache mod_fcgid/2.3.9", "apache", ""},
		{"nginx + Phusion Passenger 6.0.4", "nginx", ""},
		{"Apache-Coyote/1.1", "apache", ""},
		{"Apache-Coyote/1.1 Apache/2.4.6", "apache", "2.4.6"},
		{"nginx", "nginx", ""},
	}
	for _, c := range cases {
		if got := ExtractVersion(c.value, c.token); got != c.want {
			t.Errorf("ExtractVersion(%q, %q) = %q, want %q", c.value, c.token, got, c.want)
		}
	}
}

// "Apache-Coyote" is Tomcat's HTTP connector; it says nothing about the Apache HTTP Server,
// and its version is the connector's.
func TestKeywordInsideALongerKeywordDoesNotCount(t *testing.T) {
	cases := []struct {
		value string
		want  map[string]string
	}{
		{"Apache-Coyote/1.1", map[string]string{"Apache Tomcat": ""}},
		{"Apache-Coyote/1.1 Apache/2.4.6", map[string]string{"Apache Tomcat": "", "Apache": "2.4.6"}},
		{"Apache/2.4.41 (Ubuntu)", map[string]string{"Apache": "2.4.41"}},
	}
	for _, c := range cases {
		if got := testDetector.Detect("Server", c.value); !maps.Equal(got, c.want) {
			t.Errorf("Detect(Server: %q) = %v, want %v", c.value, got, c.want)
		}
	}
}
