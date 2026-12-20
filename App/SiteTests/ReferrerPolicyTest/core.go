// Package ReferrerPolicyTest implements the Referrer-Policy Header Analysis security test.
// See README.md for what it checks, how it grades and what it reports.
package ReferrerPolicyTest

import (
	"Engine-AntiGinx/App/SiteTests"
	"strings"
)

// New creates a new ResponseTest that analyzes Referrer-Policy header configuration.
func New() *SiteTests.ResponseTest {
	return &SiteTests.ResponseTest{
		Id:          TestId,
		Name:        TestName,
		Description: TestDescription,
		Category:    TestCategory,
		RunTest:     runTest,
	}
}

// runTest grades the policy the browser applies to the page: the last policy it recognises
// in the Referrer-Policy header, every line of it joined as one list, then replaced by each
// <meta name="referrer"> element the page carries, which the browser applies afterwards.
func runTest(params SiteTests.ResponseTestParams) SiteTests.TestResult {
	header := strings.Join(params.Response.Header.Values("Referrer-Policy"), ", ")
	metas := metaPolicies(params.Body)
	if strings.TrimSpace(header) == "" && len(metas) == 0 {
		return SiteTests.TestResult{
			Name:        TestName,
			Certainty:   100,
			ThreatLevel: SiteTests.Info,
			Metadata:    nil,
			Description: missingDescription,
		}
	}

	analysis := analyzeReferrerPolicy(header, metas)
	return SiteTests.TestResult{
		Name:        TestName,
		Certainty:   Certainty,
		ThreatLevel: evaluateReferrerPolicyThreatLevel(analysis),
		Metadata:    analysis,
		Description: generateReferrerPolicyDescription(analysis),
	}
}

// ReferrerPolicyAnalysis is what the Referrer-Policy header declares, reported as the
// result's metadata.
// Fields are in the alphabetical order of their JSON names, the order the metadata map this
// replaced was serialized in, so reports keep the same shape.
type ReferrerPolicyAnalysis struct {
	EffectivePolicy string   `json:"effective_policy"` // The last valid policy, which browsers apply
	HasUnsafe       bool     `json:"has_unsafe"`       // Whether unsafe-url appears among the valid policies
	InvalidPolicies []string `json:"invalid_policies"` // Values that are not a policy, as sent
	MetaPolicies    []string `json:"meta_policies"`    // Policies set by <meta name="referrer">, normalized, in page order
	Policies        []string `json:"policies"`         // The valid header policies, normalized, in header order
	PolicyCount     int      `json:"policy_count"`     // How many valid header policies there are
	PolicySource    string   `json:"policy_source"`    // Where the effective policy comes from: header or meta
	RawHeader       string   `json:"raw_header"`       // The header value as sent, every line joined
}

// analyzeReferrerPolicy reads the header list and then the page's <meta> policies, each valid
// one replacing the effective policy, as the browser applies them.
func analyzeReferrerPolicy(header string, metas []string) ReferrerPolicyAnalysis {
	analysis := analyzeReferrerPolicyHeader(header)
	if analysis.EffectivePolicy != "" {
		analysis.PolicySource = sourceHeader
	}
	for _, value := range metas {
		policy := SiteTests.NormalizeHeaderValue(value)
		if mapped, legacy := legacyMetaPolicies[policy]; legacy {
			policy = mapped
		}
		if !validPolicies[policy] {
			analysis.InvalidPolicies = append(analysis.InvalidPolicies, strings.TrimSpace(value))
			continue
		}
		analysis.MetaPolicies = append(analysis.MetaPolicies, policy)
		analysis.EffectivePolicy = policy
		analysis.PolicySource = sourceMeta
		if policy == "unsafe-url" {
			analysis.HasUnsafe = true
		}
	}
	return analysis
}

// analyzeReferrerPolicyHeader parses the Referrer-Policy header value and extracts policy
// directives into an analysis.
func analyzeReferrerPolicyHeader(referrerPolicyHeader string) ReferrerPolicyAnalysis {

	// Split by comma and clean up whitespace
	policyParts := strings.Split(referrerPolicyHeader, ",")
	var policies []string
	var invalidPolicies []string
	var effectivePolicy string
	hasUnsafe := false

	for _, part := range policyParts {
		policy := SiteTests.NormalizeHeaderValue(part)
		if policy == "" {
			continue
		}

		if validPolicies[policy] {
			policies = append(policies, policy)
			effectivePolicy = policy // Last valid policy takes precedence

			// Check for unsafe policies
			if policy == "unsafe-url" {
				hasUnsafe = true
			}
		} else {
			invalidPolicies = append(invalidPolicies, strings.TrimSpace(part)) // Keep original case for invalid policies
		}
	}

	return ReferrerPolicyAnalysis{
		EffectivePolicy: effectivePolicy,
		HasUnsafe:       hasUnsafe,
		InvalidPolicies: invalidPolicies,
		Policies:        policies,
		PolicyCount:     len(policies),
		RawHeader:       referrerPolicyHeader,
	}
}

// evaluateReferrerPolicyThreatLevel determines the security threat level based on Referrer-
// Policy configuration quality.
func evaluateReferrerPolicyThreatLevel(metadata ReferrerPolicyAnalysis) SiteTests.ThreatLevel {
	effectivePolicy := metadata.EffectivePolicy

	// Only unrecognised values: the browser ignores them and applies its default
	// (strict-origin-when-cross-origin in current browsers), exactly as for a missing header
	if effectivePolicy == "" {
		return SiteTests.Info
	}

	// Check for unsafe configurations
	if effectivePolicy == "unsafe-url" {
		return SiteTests.Low
	}

	// Excellent policies - recommended and secure
	switch effectivePolicy {
	case "no-referrer":
		return SiteTests.None // Maximum privacy
	case "strict-origin":
		return SiteTests.None // Strong privacy with origin info
	case "strict-origin-when-cross-origin":
		return SiteTests.None // W3C recommended balance
	case "same-origin":
		return SiteTests.None // Nothing at all sent to other origins
	}

	// Good policies - reasonable privacy protection
	switch effectivePolicy {
	case "origin":
		return SiteTests.Info // Basic privacy, only origin sent
	case "origin-when-cross-origin":
		return SiteTests.Info // Good balance for most use cases
	}

	// Weak policies or configurations
	if effectivePolicy == "no-referrer-when-downgrade" {
		return SiteTests.Low
	}

	// Note: Multiple Referrer-Policy directives are allowed for browser fallback and
	// do not, by themselves, imply higher risk. Threat level is based on the
	// evaluated effective policy and other concrete risk indicators above.

	// Fallback for unhandled cases
	return SiteTests.Low
}

// generateReferrerPolicyDescription creates a human-readable description of the Referrer-
// Policy analysis results, including findings, risks, and recommendations.
func generateReferrerPolicyDescription(metadata ReferrerPolicyAnalysis) string {
	effectivePolicy := metadata.EffectivePolicy
	policyCount := metadata.PolicyCount
	policies := metadata.Policies
	invalidPolicies := metadata.InvalidPolicies

	var description strings.Builder

	// Handle invalid policies
	if len(invalidPolicies) > 0 {
		description.WriteString("Invalid Referrer-Policy values detected: ")
		description.WriteString(strings.Join(invalidPolicies, ", "))
		description.WriteString(". ")
	}

	// Handle no valid policies
	if effectivePolicy == "" {
		description.WriteString("No valid Referrer-Policy found. Browser will use its default policy (strict-origin-when-cross-origin in current browsers; older browsers fall back to no-referrer-when-downgrade, which sends the full URL to other sites).")
		return description.String()
	}

	// Describe the effective policy
	description.WriteString("Referrer-Policy configured with '")
	description.WriteString(effectivePolicy)
	description.WriteString("'")

	if metadata.PolicySource == sourceMeta {
		description.WriteString(" by a <meta name=\"referrer\"> element, which overrides the header")
	}

	// Add multiple policies note if applicable
	if policyCount > 1 {
		description.WriteString(" (")
		description.WriteString(strings.Join(policies, ", "))
		description.WriteString(")")
	}

	description.WriteString(" - ")

	// Policy-specific descriptions and recommendations
	switch effectivePolicy {
	case "no-referrer":
		description.WriteString("excellent privacy protection. No referrer information is sent with any requests, providing maximum privacy but may break some website functionality that depends on referrer data.")

	case "strict-origin":
		description.WriteString("strong privacy protection. Only the origin is sent as referrer, and no referrer is sent when downgrading from HTTPS to HTTP, providing good security with minimal functionality impact.")

	case "strict-origin-when-cross-origin":
		description.WriteString("excellent privacy protection that balances security with functionality. This W3C recommended policy sends full URL for same-origin requests and only origin for cross-origin requests, with no referrer on protocol downgrades.")

	case "origin":
		description.WriteString("basic privacy protection. Only the origin (scheme, host, and port) is sent as referrer for all requests, which is reasonable but may still leak some information.")

	case "origin-when-cross-origin":
		description.WriteString("good balance between privacy and functionality. Full URL is sent for same-origin requests, but only origin for cross-origin requests, though still vulnerable to protocol downgrade attacks.")

	case "same-origin":
		description.WriteString("strong privacy protection. The full referrer URL is sent only with same-origin requests; requests to other origins carry no referrer at all, so nothing leaks to third parties.")

	case "no-referrer-when-downgrade":
		description.WriteString("weak privacy protection (the default of older browsers). Full referrer URL is sent except when downgrading from HTTPS to HTTP, which still allows significant information leakage in most scenarios.")

	case "unsafe-url":
		description.WriteString("unsafe configuration. The full referrer URL, including path and query string, is sent to every destination including insecure HTTP sites. This policy should be avoided.")

	default:
		description.WriteString("unrecognized policy configuration.")
	}

	// Warn only about the policy the browser applies: an unsafe-url followed by a policy the
	// browser recognises is never used
	if effectivePolicy == "unsafe-url" {
		description.WriteString(" WARNING: Contains 'unsafe-url' policy, which sends full URLs to every destination.")
	}

	if policyCount > 2 {
		description.WriteString(" Consider simplifying to a single clear policy for better maintainability.")
	}

	return description.String()
}
