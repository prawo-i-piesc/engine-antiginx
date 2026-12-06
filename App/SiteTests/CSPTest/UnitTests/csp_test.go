package UnitTests

import (
	"Engine-AntiGinx/App/SiteTests"
	"Engine-AntiGinx/App/SiteTests/CSPTest"
	"Engine-AntiGinx/App/SiteTests/UnitTestKit"
	"strings"
	"testing"
)

func TestCSPFixtures(t *testing.T) {
	cases := []struct {
		fixture   string
		level     SiteTests.ThreatLevel
		fragments []string
	}{
		{"missing_header.http", SiteTests.Medium, []string{"Missing Content-Security-Policy header"}},
		// A value that lets injected script run makes the policy unsafe whatever else it restricts
		{"unsafe_inline_script.http", SiteTests.Medium, []string{"detected but unsafe (strength: 19/100)", "Unsafe sources: script-src unsafe-inline allows any inline scripts"}},
		{"unsafe_eval_script.http", SiteTests.Medium, []string{"detected but unsafe (strength: 19/100)", "unsafe-eval permits eval() and Function() constructors", "script-src allows unsafe-eval"}},
		{"wildcard_default_src.http", SiteTests.Medium, []string{"detected but unsafe (strength: 0/100)", "default-src wildcard undermines security policy"}},
		// Without script-src, scripts take their sources from default-src
		{"unsafe_inline_default_fallback.http", SiteTests.Medium, []string{"detected but unsafe", "script-src inherits unsafe-inline from default-src", "default-src allows unsafe-inline"}},
		{"no_fetch_directives.http", SiteTests.Low, []string{"poor protection level (strength: 0/100)", "Missing 8 recommended directives"}},
		{"default_src_only.http", SiteTests.Low, []string{"poor protection level (strength: 10/100)", "Missing 7 recommended directives: base-uri, form-action, frame-ancestors, img-src, object-src, script-src, style-src."}},
		{"partial_policy.http", SiteTests.Low, []string{"weak protection level (strength: 30/100)", "Missing 5 recommended directives: base-uri, form-action, frame-ancestors, img-src, style-src."}},
		{"self_policy.http", SiteTests.Info, []string{"good protection level (strength: 60/100)", "Missing 3 recommended directives: base-uri, form-action, img-src.", "Recommendations: Add base-uri directive"}},
		// A wildcard outside the critical directives costs points but is not a critical issue
		{"wildcard_images.http", SiteTests.Info, []string{"good protection level (strength: 75/100)", "img-src allows wildcard (*), permitting any source"}},
		// script-src and style-src set their own sources, so the unsafe default has no effect
		{"default_src_unsafe_inline_overridden.http", SiteTests.Info, []string{"good protection level (strength: 70/100)", "Ignored by browsers: default-src 'unsafe-inline' (script-src and style-src set their own sources)"}},
		{"strict_nonce_policy.http", SiteTests.None, []string{"excellent protection level (strength: 100/100)"}},
		// Browsers that know nonces ignore 'unsafe-inline' beside one; it serves older browsers
		{"nonce_with_unsafe_inline.http", SiteTests.None, []string{"excellent protection level (strength: 100/100)", "Ignored by browsers: script-src 'unsafe-inline' (a nonce or hash is present)"}},
		// 'strict-dynamic' makes browsers ignore source lists and 'unsafe-inline'
		{"strict_dynamic.http", SiteTests.Low, []string{"acceptable protection level (strength: 50/100)", "script-src https: ('strict-dynamic' is present)", "script-src 'unsafe-inline' ('strict-dynamic' is present)"}},
		// script-src sets its own sources, so unsafe-eval in the default reaches no script
		{"unsafe_eval_overridden.http", SiteTests.Info, []string{"good protection level (strength: 60/100)", "default-src 'unsafe-eval' (script-src sets its own sources)"}},
		// https: admits script from any https host, an attacker's included
		{"https_scheme_script.http", SiteTests.Medium, []string{"detected but unsafe (strength: 19/100)", "script-src allows the https: scheme"}},
		// data: images are ordinary and not a finding
		{"data_images.http", SiteTests.Info, []string{"good protection level (strength: 70/100)"}},
		// Stylesheets from anywhere cost points but run no script
		{"style_wildcard.http", SiteTests.Low, []string{"acceptable protection level (strength: 45/100)", "style-src allows wildcard (*)"}},
		// Every policy is enforced, so the page is as protected as its strictest one
		{"multiple_policies.http", SiteTests.None, []string{"excellent protection level (strength: 100/100)", "The page enforces 2 policies"}},
		// A report-only policy blocks nothing
		{"report_only.http", SiteTests.Medium, []string{"Missing Content-Security-Policy header", "Report-Only header is present, but it only reports violations"}},
		// A <meta> policy counts, but browsers drop frame-ancestors from it
		{"meta_policy.http", SiteTests.None, []string{"excellent protection level (strength: 80/100)", "set by a <meta> element", "frame-ancestors (not honoured in a <meta> policy)", "Missing 1 recommended directives: frame-ancestors"}},
		// Markup in a comment or a script string is not a policy
		{"meta_in_comment.http", SiteTests.Medium, []string{"Missing Content-Security-Policy header"}},
	}
	for _, c := range cases {
		t.Run(c.fixture, func(t *testing.T) {
			result := UnitTestKit.RunResponse(t, CSPTest.New(), c.fixture)
			UnitTestKit.Expect(t, result, c.level, c.fragments...)
		})
	}
}

func TestCSPOverriddenDefaultIsNotCritical(t *testing.T) {
	result := UnitTestKit.RunResponse(t, CSPTest.New(), "default_src_unsafe_inline_overridden.http")
	if strings.Contains(result.Description, "unsafe (strength") || strings.Contains(result.Description, "Unsafe sources") {
		t.Errorf("unsafe default overridden by script-src reported as critical: %s", result.Description)
	}
}

// The policy is a map, so the order of findings must come from sorting, not iteration.
func TestCSPOutputIsDeterministic(t *testing.T) {
	for _, fixture := range []string{"default_src_only.http", "unsafe_inline_default_fallback.http", "no_fetch_directives.http"} {
		first := UnitTestKit.RunResponse(t, CSPTest.New(), fixture)
		for range 20 {
			if again := UnitTestKit.RunResponse(t, CSPTest.New(), fixture); again.Description != first.Description {
				t.Fatalf("%s: description changed between runs:\n%s\n%s", fixture, first.Description, again.Description)
			}
		}
	}
}

func TestCSPMetadata(t *testing.T) {
	metadata := UnitTestKit.Metadata(t, UnitTestKit.RunResponse(t, CSPTest.New(), "self_policy.http"))
	if metadata["policyStrength"] != float64(60) || metadata["protectionLevel"] != "good" {
		t.Errorf("strength %v, level %v, want 60 and good", metadata["policyStrength"], metadata["protectionLevel"])
	}
	compliance, _ := metadata["directiveCompliance"].(map[string]any)
	if compliance["object-src"] != "excellent" || compliance["script-src"] != "fair" {
		t.Errorf("directive compliance %v", compliance)
	}
	missing, _ := metadata["missingDirectives"].([]any)
	if len(missing) != 3 || missing[0] != "base-uri" || missing[1] != "form-action" || missing[2] != "img-src" {
		t.Errorf("missing directives %v, want base-uri, form-action, img-src", metadata["missingDirectives"])
	}
	actions, _ := metadata["recommendedActions"].([]any)
	if len(actions) != 3 || !strings.HasPrefix(actions[0].(string), "Add base-uri directive") {
		t.Errorf("recommended actions %v", metadata["recommendedActions"])
	}
}

func TestCSPMetadataListsUnsafeValues(t *testing.T) {
	metadata := UnitTestKit.Metadata(t, UnitTestKit.RunResponse(t, CSPTest.New(), "unsafe_inline_script.http"))
	unsafe, _ := metadata["unsafeDirectives"].([]any)
	if len(unsafe) != 1 || unsafe[0] != "script-src: 'unsafe-inline'" {
		t.Errorf("unsafe directives %v", metadata["unsafeDirectives"])
	}
	if missing, _ := metadata["missingDirectives"].([]any); len(missing) != 0 {
		t.Errorf("complete policy reported missing directives %v", missing)
	}
	if metadata["protectionLevel"] != "unsafe" || metadata["policyStrength"] != float64(19) {
		t.Errorf("level %v, strength %v, want unsafe and 19", metadata["protectionLevel"], metadata["policyStrength"])
	}

	metadata = UnitTestKit.Metadata(t, UnitTestKit.RunResponse(t, CSPTest.New(), "unsafe_inline_default_fallback.http"))
	critical, _ := metadata["criticalVulns"].([]any)
	if len(critical) != 1 || critical[0] != "script-src inherits unsafe-inline from default-src, allowing any inline scripts" {
		t.Errorf("critical vulnerabilities %v", metadata["criticalVulns"])
	}
}

// Values browsers do not apply are reported apart from the unsafe ones and cost no points.
func TestCSPIgnoredValuesAreNotUnsafe(t *testing.T) {
	metadata := UnitTestKit.Metadata(t, UnitTestKit.RunResponse(t, CSPTest.New(), "strict_dynamic.http"))
	if unsafe, _ := metadata["unsafeDirectives"].([]any); len(unsafe) != 0 {
		t.Errorf("ignored values counted as unsafe: %v", unsafe)
	}
	if ignored, _ := metadata["ignoredValues"].([]any); len(ignored) != 2 {
		t.Errorf("ignored values %v, want https: and 'unsafe-inline'", metadata["ignoredValues"])
	}
	if critical, _ := metadata["criticalVulns"].([]any); len(critical) != 0 {
		t.Errorf("critical vulnerabilities %v, want none", critical)
	}
}

// The graded policy says where it came from and how many the page enforces.
func TestCSPPolicySource(t *testing.T) {
	metadata := UnitTestKit.Metadata(t, UnitTestKit.RunResponse(t, CSPTest.New(), "meta_policy.http"))
	if metadata["source"] != "meta" || metadata["policyCount"] != float64(1) {
		t.Errorf("source %v, count %v, want meta and 1", metadata["source"], metadata["policyCount"])
	}
	if _, kept := metadata["directives"].(map[string]any)["frame-ancestors"]; kept {
		t.Error("frame-ancestors kept in a <meta> policy")
	}

	metadata = UnitTestKit.Metadata(t, UnitTestKit.RunResponse(t, CSPTest.New(), "multiple_policies.http"))
	if metadata["source"] != "header" || metadata["policyCount"] != float64(2) {
		t.Errorf("source %v, count %v, want header and 2", metadata["source"], metadata["policyCount"])
	}
}
