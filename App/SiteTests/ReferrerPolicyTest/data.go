package ReferrerPolicyTest

// validPolicies are the policy tokens the Referrer-Policy header is allowed to carry.
var validPolicies = map[string]bool{
	"no-referrer":                     true,
	"no-referrer-when-downgrade":      true,
	"origin":                          true,
	"origin-when-cross-origin":        true,
	"same-origin":                     true,
	"strict-origin":                   true,
	"strict-origin-when-cross-origin": true,
	"unsafe-url":                      true,
}

// legacyMetaPolicies are the older keywords a <meta name="referrer"> element may still use,
// mapped to the policy the browser applies for each (HTML, "Standard metadata names").
var legacyMetaPolicies = map[string]string{
	"never":                   "no-referrer",
	"default":                 "strict-origin-when-cross-origin",
	"always":                  "unsafe-url",
	"origin-when-crossorigin": "origin-when-cross-origin",
}
