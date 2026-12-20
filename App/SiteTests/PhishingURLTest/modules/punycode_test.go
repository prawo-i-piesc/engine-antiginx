package modules

import "testing"

func TestDecodeHostname(t *testing.T) {
	cases := map[string]string{
		"xn--pypal-4ve.com":    "pаypal.com", // Cyrillic а
		"www.xn--bcher-kva.de": "www.bücher.de",
		"xn--le-6kc8da.com":    "аррle.com",
		"example.com":          "example.com",
		"xn--invalid-!!.com":   "xn--invalid-!!.com", // not Punycode, kept as it is
		"xn--80ak6aa92e.com":   "аррӏе.com",
	}
	for host, want := range cases {
		if got := decodeHostname(host); got != want {
			t.Errorf("decodeHostname(%q) = %q, want %q", host, got, want)
		}
	}
}
