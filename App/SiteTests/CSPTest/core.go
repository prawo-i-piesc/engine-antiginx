// Package CSPTest implements the Content Security Policy Analysis security test.
// See README.md for what it checks, how it grades and what it reports.
package CSPTest

import (
	helpers "Engine-AntiGinx/App/Helpers"
	"Engine-AntiGinx/App/SiteTests"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// New creates a new ResponseTest that analyzes Content Security Policy (CSP) header
// configuration.
func New() *SiteTests.ResponseTest {
	return &SiteTests.ResponseTest{
		Id:          TestId,
		Name:        TestName,
		Description: TestDescription,
		Category:    TestCategory,
		RunTest:     runTest,
	}
}

// runTest grades the policies the page enforces. A resource loads only if every policy allows it,
// so the page is at least as protected as its strictest policy, and that one is graded.
func runTest(params SiteTests.ResponseTestParams) SiteTests.TestResult {
	policies := collectPolicies(params.Response.Header, params.Body)
	if len(policies) == 0 {
		// An absent policy is a fact rather than an inference, so it carries no metadata
		description := missingDescription
		if params.Response.Header.Get("Content-Security-Policy-Report-Only") != "" {
			description += reportOnlyNote
		}
		return SiteTests.TestResult{
			Name:        TestName,
			Certainty:   Certainty,
			ThreatLevel: SiteTests.Medium,
			Description: description,
		}
	}

	var graded CSPAnalysis
	for index, policy := range policies {
		if analysis := analyzePolicy(policy); index == 0 || stronger(analysis, graded) {
			graded = analysis
		}
	}
	graded.PolicyCount = len(policies)

	return SiteTests.TestResult{
		Name:        TestName,
		Certainty:   Certainty,
		ThreatLevel: evaluateCSPThreatLevel(graded),
		Metadata:    graded,
		Description: generateCSPDescription(graded),
	}
}

// CSPAnalysis represents the parsed and analyzed CSP configuration
type CSPAnalysis struct {
	HasCSP              bool                `json:"hasCSP"`
	Source              string              `json:"source"`      // header or meta
	PolicyCount         int                 `json:"policyCount"` // Policies the page enforces
	Directives          map[string][]string `json:"directives"`
	SecurityIssues      []string            `json:"securityIssues"`
	MissingDirectives   []string            `json:"missingDirectives"`
	UnsafeDirectives    []string            `json:"unsafeDirectives"`
	IgnoredValues       []string            `json:"ignoredValues"` // Values browsers do not apply
	ProtectionLevel     string              `json:"protectionLevel"`
	RecommendedActions  []string            `json:"recommendedActions"`
	DirectiveCompliance map[string]string   `json:"directiveCompliance"`
	PolicyStrength      int                 `json:"policyStrength"` // 0-100 score
	CriticalVulns       []string            `json:"criticalVulns"`

	active map[string][]string // Each directive's values without the ignored ones
}

// protectionRank orders protection levels from the weakest.
var protectionRank = map[string]int{"unsafe": 0, "poor": 1, "weak": 2, "acceptable": 3, "good": 4, "excellent": 5}

// stronger reports whether one analysed policy protects more than another.
func stronger(a, b CSPAnalysis) bool {
	if protectionRank[a.ProtectionLevel] != protectionRank[b.ProtectionLevel] {
		return protectionRank[a.ProtectionLevel] > protectionRank[b.ProtectionLevel]
	}
	return a.PolicyStrength > b.PolicyStrength
}

// analyzePolicy performs comprehensive analysis of one policy
func analyzePolicy(p policy) CSPAnalysis {
	analysis := CSPAnalysis{
		HasCSP:              true,
		Source:              p.source,
		Directives:          SiteTests.ParseDirectives(p.value),
		SecurityIssues:      []string{},
		MissingDirectives:   []string{},
		UnsafeDirectives:    []string{},
		IgnoredValues:       []string{},
		RecommendedActions:  []string{},
		DirectiveCompliance: make(map[string]string),
		CriticalVulns:       []string{},
		active:              make(map[string][]string),
	}

	// A <meta> policy cannot set these, so browsers drop them and the page lacks them
	if p.source == sourceMeta {
		for _, name := range metaIgnoredDirectives {
			if _, exists := analysis.Directives[name]; exists {
				delete(analysis.Directives, name)
				analysis.IgnoredValues = append(analysis.IgnoredValues, name+" (not honoured in a <meta> policy)")
			}
		}
	}

	analyzeDirectiveSecurity(&analysis)
	checkMissingDirectives(&analysis)
	calculatePolicyStrength(&analysis)
	determineCSPProtectionLevel(&analysis)

	sort.Strings(analysis.SecurityIssues)
	sort.Strings(analysis.UnsafeDirectives)
	sort.Strings(analysis.IgnoredValues)
	sort.Strings(analysis.CriticalVulns)
	sort.Strings(analysis.MissingDirectives)
	sort.Strings(analysis.RecommendedActions)

	return analysis
}

// governing returns the directive whose sources the browser applies to a fetch directive: the
// directive itself, or default-src when the policy leaves it out, or "" when neither is set.
func governing(directives map[string][]string, name string) string {
	if _, exists := directives[name]; exists {
		return name
	}
	if _, exists := directives["default-src"]; exists {
		return "default-src"
	}
	return ""
}

// analyzeDirectiveSecurity checks each directive for unsafe values. A value is critical only
// when it lets injected code run: in the directive governing scripts, or for a source list,
// in the one governing plugins.
func analyzeDirectiveSecurity(analysis *CSPAnalysis) {
	scriptDirective := governing(analysis.Directives, "script-src")
	objectDirective := governing(analysis.Directives, "object-src")

	names := make([]string, 0, len(analysis.Directives))
	for directiveName := range analysis.Directives {
		names = append(names, directiveName)
	}
	sort.Strings(names)

	for _, directiveName := range names {
		values := activeValues(analysis, directiveName, analysis.Directives[directiveName])
		analysis.active[directiveName] = values
		runsScript := directiveName == scriptDirective
		loadsCode := runsScript || directiveName == objectDirective

		for _, value := range values {
			valueLower := strings.ToLower(value)
			switch {
			case valueLower == "'unsafe-inline'":
				flagUnsafe(analysis, directiveName, value, fmt.Sprintf("%s allows unsafe-inline, negating XSS protection", directiveName))
				if directiveName == "script-src" {
					addCriticalVuln(analysis, "script-src unsafe-inline allows any inline scripts")
				} else if runsScript {
					addCriticalVuln(analysis, "script-src inherits unsafe-inline from default-src, allowing any inline scripts")
				}
			case valueLower == "'unsafe-eval'":
				flagUnsafe(analysis, directiveName, value, fmt.Sprintf("%s allows unsafe-eval, enabling code injection", directiveName))
				if runsScript {
					addCriticalVuln(analysis, "unsafe-eval permits eval() and Function() constructors")
				}
			case valueLower == "*":
				flagUnsafe(analysis, directiveName, value, fmt.Sprintf("%s allows wildcard (*), permitting any source", directiveName))
				if loadsCode {
					addCriticalVuln(analysis, fmt.Sprintf("%s wildcard undermines security policy", directiveName))
				}
			case loadsCode && slices.Contains(broadSchemes, valueLower):
				// data: or https: in an image directive is ordinary; for code it admits any host
				flagUnsafe(analysis, directiveName, value, fmt.Sprintf("%s allows any %s source", directiveName, valueLower))
				addCriticalVuln(analysis, fmt.Sprintf("%s allows the %s scheme, so code can be loaded from any such source", directiveName, valueLower))
			}
		}

		evaluateDirectiveCompliance(analysis, directiveName, values)
	}
}

// activeValues returns the values of a directive that browsers apply, recording the rest as
// ignored:
//   - 'unsafe-inline' next to a nonce or hash, which browsers ignore so that the value only
//     serves browsers too old to know nonces,
//   - 'unsafe-inline' and source lists next to 'strict-dynamic' in script-src,
//   - 'unsafe-inline' and 'unsafe-eval' in default-src when no directive inherits them.
func activeValues(analysis *CSPAnalysis, directiveName string, values []string) []string {
	inheritedByScript := directiveName == "default-src" && governing(analysis.Directives, "script-src") == "default-src"
	inheritedByStyle := directiveName == "default-src" && governing(analysis.Directives, "style-src") == "default-src"
	nonceOrHash := containsNonce(values) || containsHash(values)
	strictDynamic := directiveName == "script-src" && hasValue(values, "'strict-dynamic'")

	active := []string{}
	for _, value := range values {
		valueLower := strings.ToLower(value)
		reason := ""
		switch {
		case valueLower == "'unsafe-inline'" && strictDynamic:
			reason = "'strict-dynamic' is present"
		case valueLower == "'unsafe-inline'" && nonceOrHash:
			reason = "a nonce or hash is present"
		case strictDynamic && (valueLower == "*" || slices.Contains(broadSchemes, valueLower)):
			reason = "'strict-dynamic' is present"
		case directiveName == "default-src" && valueLower == "'unsafe-inline'" && !inheritedByScript && !inheritedByStyle:
			reason = "script-src and style-src set their own sources"
		case directiveName == "default-src" && valueLower == "'unsafe-eval'" && !inheritedByScript:
			reason = "script-src sets its own sources"
		}
		if reason != "" {
			analysis.IgnoredValues = append(analysis.IgnoredValues, fmt.Sprintf("%s %s (%s)", directiveName, value, reason))
			continue
		}
		active = append(active, value)
	}
	return active
}

// flagUnsafe records an unsafe value that browsers apply, and the issue it raises.
func flagUnsafe(analysis *CSPAnalysis, directiveName string, value string, issue string) {
	analysis.UnsafeDirectives = append(analysis.UnsafeDirectives, fmt.Sprintf("%s: %s", directiveName, value))
	analysis.SecurityIssues = append(analysis.SecurityIssues, issue)
}

// addCriticalVuln records a critical vulnerability once, however many directives show it.
func addCriticalVuln(analysis *CSPAnalysis, vuln string) {
	if !helpers.StringInSlice(analysis.CriticalVulns, vuln) {
		analysis.CriticalVulns = append(analysis.CriticalVulns, vuln)
	}
}

// evaluateDirectiveCompliance assesses individual directive configurations, on the values
// browsers apply
func evaluateDirectiveCompliance(analysis *CSPAnalysis, directiveName string, values []string) {
	switch directiveName {
	case "default-src":
		if hasValue(values, "*") {
			analysis.DirectiveCompliance[directiveName] = "poor"
		} else if hasValue(values, "'none'") || hasValue(values, "'self'") {
			analysis.DirectiveCompliance[directiveName] = "good"
		} else {
			analysis.DirectiveCompliance[directiveName] = "fair"
		}

	case "script-src":
		analysis.DirectiveCompliance[directiveName] = scriptCompliance(values)

	case "object-src":
		if hasValue(values, "'none'") {
			analysis.DirectiveCompliance[directiveName] = "excellent"
		} else {
			analysis.DirectiveCompliance[directiveName] = "fair"
		}

	case "style-src":
		if hasValue(values, "'unsafe-inline'") || hasValue(values, "*") {
			analysis.DirectiveCompliance[directiveName] = "poor"
		} else if containsNonce(values) || containsHash(values) {
			analysis.DirectiveCompliance[directiveName] = "good"
		} else {
			analysis.DirectiveCompliance[directiveName] = "fair"
		}

	default:
		analysis.DirectiveCompliance[directiveName] = "present"
	}
}

// scriptCompliance grades the source list that governs scripts: no script at all, or only
// scripts carrying a nonce or hash, is strict.
func scriptCompliance(values []string) string {
	switch {
	case hasValue(values, "'none'"):
		return "excellent"
	case hasValue(values, "'unsafe-inline'") || hasValue(values, "'unsafe-eval'") || hasValue(values, "*") ||
		slices.ContainsFunc(values, func(value string) bool { return slices.Contains(broadSchemes, strings.ToLower(value)) }):
		return "poor"
	case containsNonce(values) || containsHash(values):
		return "good"
	default:
		return "fair"
	}
}

// checkMissingDirectives identifies important missing CSP directives
func checkMissingDirectives(analysis *CSPAnalysis) {
	// Sorted, so the report and the recommendations it leads with are the same on every run
	directives := make([]string, 0, len(recommendedDirectives))
	for directive := range recommendedDirectives {
		directives = append(directives, directive)
	}
	sort.Strings(directives)

	for _, directive := range directives {
		if _, exists := analysis.Directives[directive]; !exists {
			analysis.MissingDirectives = append(analysis.MissingDirectives, directive)
			analysis.RecommendedActions = append(analysis.RecommendedActions, fmt.Sprintf("Add %s directive: %s", directive, recommendedDirectives[directive]))
		}
	}
}

// calculatePolicyStrength scores the policy from 0 to 100: points for each recommended
// directive it sets, bonuses when the sources that govern scripts and plugins are strict, and
// a penalty for each unsafe value browsers apply.
func calculatePolicyStrength(analysis *CSPAnalysis) {
	score := 0
	for directive := range recommendedDirectives {
		if _, exists := analysis.Directives[directive]; exists {
			score += directivePoints
		}
	}

	if script := governing(analysis.Directives, "script-src"); script != "" {
		if compliance := scriptCompliance(analysis.active[script]); compliance == "excellent" || compliance == "good" {
			score += strictScriptBonus
		}
	}
	if object := governing(analysis.Directives, "object-src"); object != "" && hasValue(analysis.active[object], "'none'") {
		score += noObjectBonus
	}

	score -= len(analysis.UnsafeDirectives) * unsafeValuePenalty
	analysis.PolicyStrength = max(0, min(100, score))
}

// determineCSPProtectionLevel sets overall protection assessment. A critical vulnerability
// lets injected script run whatever else the policy restricts, so the policy is rated unsafe,
// whatever its coverage, and its strength is capped below the weak band.
func determineCSPProtectionLevel(analysis *CSPAnalysis) {
	if len(analysis.CriticalVulns) > 0 {
		analysis.PolicyStrength = min(analysis.PolicyStrength, criticalStrengthCap)
		analysis.ProtectionLevel = "unsafe"
		return
	}
	switch {
	case analysis.PolicyStrength >= 80:
		analysis.ProtectionLevel = "excellent"
	case analysis.PolicyStrength >= 60:
		analysis.ProtectionLevel = "good"
	case analysis.PolicyStrength >= 40:
		analysis.ProtectionLevel = "acceptable"
	case analysis.PolicyStrength >= 20:
		analysis.ProtectionLevel = "weak"
	default:
		analysis.ProtectionLevel = "poor"
	}
}

// evaluateCSPThreatLevel determines the threat level based on CSP analysis
func evaluateCSPThreatLevel(analysis CSPAnalysis) SiteTests.ThreatLevel {
	// A policy that lets injected script run is the same exposure as no policy (ZAP 10055)
	switch analysis.ProtectionLevel {
	case "unsafe":
		return SiteTests.Medium
	case "excellent":
		return SiteTests.None
	case "good":
		return SiteTests.Info
	default:
		// acceptable, weak and poor: the policy is in place but protects little
		return SiteTests.Low
	}
}

// generateCSPDescription creates a detailed description of CSP findings
func generateCSPDescription(analysis CSPAnalysis) string {
	var description strings.Builder

	// Overall assessment
	if analysis.ProtectionLevel == "unsafe" {
		_, _ = fmt.Fprintf(&description, "Content Security Policy detected but unsafe (strength: %d/100) - it does not stop injected script from running. ",
			analysis.PolicyStrength)
	} else {
		_, _ = fmt.Fprintf(&description, "Content Security Policy detected with %s protection level (strength: %d/100). ",
			analysis.ProtectionLevel, analysis.PolicyStrength)
	}

	// Where the graded policy came from
	if analysis.PolicyCount > 1 {
		_, _ = fmt.Fprintf(&description, "The page enforces %d policies; the strictest is graded, since a resource must pass every one of them. ", analysis.PolicyCount)
	}
	if analysis.Source == sourceMeta {
		description.WriteString("The policy is set by a <meta> element. ")
	}

	// Vulnerabilities that defeat the policy
	if len(analysis.CriticalVulns) > 0 {
		description.WriteString("Unsafe sources: ")
		description.WriteString(strings.Join(analysis.CriticalVulns, "; "))
		description.WriteString(". ")
	}

	// Security issues
	if len(analysis.SecurityIssues) > 0 {
		description.WriteString("Security concerns: ")
		description.WriteString(strings.Join(analysis.SecurityIssues, "; "))
		description.WriteString(". ")
	}

	// Values the policy declares but browsers do not apply
	if len(analysis.IgnoredValues) > 0 {
		description.WriteString("Ignored by browsers: ")
		description.WriteString(strings.Join(analysis.IgnoredValues, "; "))
		description.WriteString(". ")
	}

	// Missing directives
	if len(analysis.MissingDirectives) > 0 {
		_, _ = fmt.Fprintf(&description, "Missing %d recommended directives: %s. ",
			len(analysis.MissingDirectives), strings.Join(analysis.MissingDirectives, ", "))
	}

	// Recommendations
	if len(analysis.RecommendedActions) > 0 {
		description.WriteString("Recommendations: ")
		description.WriteString(strings.Join(analysis.RecommendedActions[:min(3, len(analysis.RecommendedActions))], "; "))
		description.WriteString(".")
	}

	return strings.TrimSpace(description.String())
}

// hasValue reports whether a source list contains a keyword, ignoring case as browsers do.
func hasValue(values []string, keyword string) bool {
	return slices.ContainsFunc(values, func(value string) bool { return strings.EqualFold(value, keyword) })
}

var (
	nonceRegex = regexp.MustCompile(`(?i)^'nonce-[A-Za-z0-9+/_=-]+'$`)
	hashRegex  = regexp.MustCompile(`(?i)^'sha(256|384|512)-[A-Za-z0-9+/_-]+=*'$`)
)

func containsNonce(values []string) bool {
	return slices.ContainsFunc(values, nonceRegex.MatchString)
}

func containsHash(values []string) bool {
	return slices.ContainsFunc(values, hashRegex.MatchString)
}
