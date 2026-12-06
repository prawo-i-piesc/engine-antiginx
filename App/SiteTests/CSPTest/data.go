package CSPTest

// The directive vocabulary this test judges a policy against.

// broadSchemes are the scheme sources that admit any host using the scheme, so in a directive
// that governs script they let an attacker load script from a server of their own.
var broadSchemes = []string{"http:", "https:", "data:"}

// recommendedDirectives are the directives a policy is expected to set, mapped to what each of
// them is for, so a report can say why the missing one mattered. Each one present adds to the
// policy's strength.
var recommendedDirectives = map[string]string{
	"default-src":     "Sets fallback policy for resource loading",
	"script-src":      "Controls script execution and loading",
	"object-src":      "Prevents Flash/plugin attacks",
	"style-src":       "Controls stylesheet loading",
	"img-src":         "Controls image loading sources",
	"frame-ancestors": "Prevents clickjacking attacks",
	"base-uri":        "Prevents base tag injection attacks",
	"form-action":     "Controls form submission targets",
}

// metaIgnoredDirectives are the directives browsers ignore in a policy delivered through a
// <meta> element.
var metaIgnoredDirectives = []string{"frame-ancestors", "report-uri", "sandbox"}
