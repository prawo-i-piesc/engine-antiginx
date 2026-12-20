// Package PermissionsPolicyTest implements the Permissions-Policy Header Analysis security test.
// See README.md for what it checks, how it grades and what it reports.
package PermissionsPolicyTest

import (
	"Engine-AntiGinx/App/SiteTests"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// check wires this test's analysis stages into the shared single-header test shape.
var check = SiteTests.HeaderTest[PermissionsPolicyAnalysis]{
	Name:               TestName,
	Header:             "Permissions-Policy",
	CombineValues:      true,
	MissingLevel:       SiteTests.Low,
	MissingDescription: missingDescription,
	Certainty:          Certainty,
	Analyze:            analyzePermissionsPolicyHeader,
	Evaluate:           evaluatePermissionsPolicyThreatLevel,
	Describe:           generatePermissionsPolicyDescription,
}

// New creates a new ResponseTest that analyzes Permissions-Policy header configuration.
func New() *SiteTests.ResponseTest {
	return &SiteTests.ResponseTest{
		Id:          TestId,
		Name:        TestName,
		Description: TestDescription,
		Category:    TestCategory,
		RunTest:     check.Run,
	}
}

// allowlist is how a directive's value grants a feature, read as the browser reads it.
type allowlist struct {
	valid      bool // The value has a form the policy defines; any other member is ignored
	restricted bool // No origin beyond the page itself: () or self
	wildcard   bool // Granted to every origin with *
}

// readAllowlist interprets a dictionary member as an allowlist (Permissions Policy, section
// 9.2): the token * or a list containing it grants every origin, the token self or a list of
// self and origin strings grants those origins. Inside a list, items of any other kind, such
// as the string "self" or the token none, are ignored; a member of any other form is ignored
// as a whole.
func readAllowlist(member sfMember) allowlist {
	if !member.isList {
		switch {
		case member.item.kind == itemToken && member.item.value == "*":
			return allowlist{valid: true, wildcard: true}
		case member.item.kind == itemToken && member.item.value == "self":
			return allowlist{valid: true, restricted: true}
		}
		return allowlist{}
	}

	origins := 0
	for _, element := range member.list {
		switch {
		case element.kind == itemToken && element.value == "*":
			return allowlist{valid: true, wildcard: true}
		case element.kind == itemString && isOrigin(element.value):
			origins++
		}
	}
	return allowlist{valid: true, restricted: origins == 0}
}

// isOrigin reports whether a string names an origin, such as "https://example.com".
func isOrigin(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme != "" && parsed.Host != ""
}

// PermissionsPolicyAnalysis is what the Permissions-Policy header declares, reported as the
// result's metadata.
// Fields are in the alphabetical order of their JSON names, the order the metadata map this
// replaced was serialized in, so reports keep the same shape.
type PermissionsPolicyAnalysis struct {
	AllowedFeatures    []string `json:"allowed_features"`    // Other features opened beyond the page itself
	DangerousAllowed   []string `json:"dangerous_allowed"`   // Dangerous features left unrestricted
	RawHeader          string   `json:"raw_header"`          // The value as sent
	RestrictedFeatures []string `json:"restricted_features"` // Dangerous or suspicious features limited to none or self
	SuspiciousAllowed  []string `json:"suspicious_allowed"`  // Suspicious features left unrestricted
	TotalDirectives    int      `json:"total_directives"`    // Well-formed feature=allowlist directives; malformed entries are not counted
	WildcardFeatures   []string `json:"wildcard_features"`   // Features whose allowlist contains *
}

// analyzePermissionsPolicyHeader parses the Permissions-Policy header value and extracts
// feature directives into an analysis. A value that is not a valid structured dictionary is
// discarded by the browser as a whole, so it yields no directive at all.
func analyzePermissionsPolicyHeader(permissionsPolicyHeader string) PermissionsPolicyAnalysis {
	analysis := PermissionsPolicyAnalysis{RawHeader: permissionsPolicyHeader}
	dictionary, err := parseDictionary(permissionsPolicyHeader)
	if err != nil {
		return analysis
	}

	for _, feature := range dictionary.keys {
		grant := readAllowlist(dictionary.members[feature])
		if !grant.valid {
			continue
		}
		analysis.TotalDirectives++

		if grant.wildcard {
			analysis.WildcardFeatures = append(analysis.WildcardFeatures, feature)
		}

		switch {
		case slices.Contains(dangerousFeatures, feature) && grant.restricted,
			slices.Contains(suspiciousFeatures, feature) && grant.restricted:
			analysis.RestrictedFeatures = append(analysis.RestrictedFeatures, feature)
		case slices.Contains(dangerousFeatures, feature):
			analysis.DangerousAllowed = append(analysis.DangerousAllowed, feature)
		case slices.Contains(suspiciousFeatures, feature):
			analysis.SuspiciousAllowed = append(analysis.SuspiciousAllowed, feature)
		case !grant.restricted:
			analysis.AllowedFeatures = append(analysis.AllowedFeatures, feature)
		}
	}
	return analysis
}

// evaluatePermissionsPolicyThreatLevel determines the security threat level based on
// Permissions-Policy configuration.
func evaluatePermissionsPolicyThreatLevel(metadata PermissionsPolicyAnalysis) SiteTests.ThreatLevel {
	dangerousAllowed := metadata.DangerousAllowed
	suspiciousAllowed := metadata.SuspiciousAllowed
	wildcardFeatures := metadata.WildcardFeatures
	totalDirectives := metadata.TotalDirectives

	// A permissive policy is a missing defence-in-depth layer (ZAP 10063), however many
	// features it leaves open: dangerous features, wildcards, several tracking features or a
	// minimal policy are all Low
	if len(dangerousAllowed) > 0 || len(wildcardFeatures) > 0 ||
		len(suspiciousAllowed) >= 2 || totalDirectives < minimalPolicyDirectives {
		return SiteTests.Low
	}

	// Info if some suspicious features allowed
	if len(suspiciousAllowed) > 0 {
		return SiteTests.Info
	}

	// Good configuration with comprehensive restrictions
	if totalDirectives >= comprehensivePolicyDirectives {
		return SiteTests.None
	}

	return SiteTests.Info
}

// generatePermissionsPolicyDescription creates a human-readable description of the
// Permissions-Policy analysis results.
func generatePermissionsPolicyDescription(metadata PermissionsPolicyAnalysis) string {
	dangerousAllowed := metadata.DangerousAllowed
	suspiciousAllowed := metadata.SuspiciousAllowed
	wildcardFeatures := metadata.WildcardFeatures
	restrictedFeatures := metadata.RestrictedFeatures
	totalDirectives := metadata.TotalDirectives
	threatLevel := evaluatePermissionsPolicyThreatLevel(metadata)

	// A header the browser cannot parse into a single directive restricts nothing, exactly
	// like a missing one
	if totalDirectives == 0 {
		return "Permissions-Policy header contains no valid directives (expected a structured dictionary of feature=allowlist pairs such as camera=(), without a trailing comma) - browsers ignore it, leaving every feature at its default allowlist"
	}

	var description strings.Builder

	description.WriteString("Permissions-Policy header configured with ")
	description.WriteString(strconv.Itoa(totalDirectives))
	description.WriteString(" directives")

	if len(restrictedFeatures) > 0 {
		description.WriteString(". Properly restricts features: ")
		description.WriteString(strings.Join(restrictedFeatures, ", "))
	}

	if len(dangerousAllowed) > 0 {
		description.WriteString(". WARNING: Allows dangerous features: ")
		description.WriteString(strings.Join(dangerousAllowed, ", "))
	}

	if len(suspiciousAllowed) > 0 {
		description.WriteString(". Allows suspicious features: ")
		description.WriteString(strings.Join(suspiciousAllowed, ", "))
	}

	if len(wildcardFeatures) > 0 {
		description.WriteString(". WARNING: Uses wildcards for features: ")
		description.WriteString(strings.Join(wildcardFeatures, ", "))
	}

	// The closing verdict follows the grade, so a policy graded Low is never called excellent
	switch threatLevel {
	case SiteTests.None:
		description.WriteString(". Excellent security configuration")
	case SiteTests.Info:
		description.WriteString(". Good security configuration")
	case SiteTests.Low:
		if totalDirectives < minimalPolicyDirectives {
			description.WriteString(". Minimal policy - most browser features are left at their default allowlists")
		}
	}

	return description.String()
}
