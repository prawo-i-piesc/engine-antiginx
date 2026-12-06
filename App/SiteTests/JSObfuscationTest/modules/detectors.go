// Package modules holds the stage implementations of the JavaScript Obfuscation Detection test.
// It is used by its own core.go and nothing else.
package modules

import (
	"Engine-AntiGinx/App/SiteTests"
	"fmt"
	"regexp"
	"strings"
)

// Patterns are the compiled expressions the detectors match against.
type Patterns struct {
	Script             *regexp.Regexp
	ScriptAttribute    *regexp.Regexp
	DynamicExecution   map[string]*regexp.Regexp
	EvalOfDecoder      *regexp.Regexp
	Atob               *regexp.Regexp
	Unescape           *regexp.Regexp
	CharCode           *regexp.Regexp
	LargeCharCodeArray *regexp.Regexp
	HexEscape          *regexp.Regexp
	UnicodeEscape      *regexp.Regexp
	Base64Literal      *regexp.Regexp
	StringConcat       *regexp.Regexp
	BracketAccess      *regexp.Regexp
	HexArray           *regexp.Regexp
	MultilayerDecode   *regexp.Regexp
	SelfDecryptLoop    *regexp.Regexp
	SuspiciousKeywords []string
}

// Detector runs every obfuscation detector over a page.
type Detector struct {
	Patterns Patterns
}

// JSObfuscationAnalysis represents the comprehensive obfuscation analysis
type JSObfuscationAnalysis struct {
	HasObfuscation      bool     `json:"hasObfuscation"`
	ObfuscationScore    int      `json:"obfuscationScore"` // 0-100
	ObfuscationPatterns []string `json:"obfuscationPatterns"`
	SuspiciousPatterns  []string `json:"suspiciousPatterns"`
	MaliciousIndicators []string `json:"maliciousIndicators"`
	EncodingMethods     []string `json:"encodingMethods"`
	DynamicExecution    int      `json:"dynamicExecution"` // Count of eval/Function calls
	EncodedStrings      int      `json:"encodedStrings"`   // Count of encoded strings
	CharCodeUsage       int      `json:"charCodeUsage"`    // String.fromCharCode usage
	HexEscapes          int      `json:"hexEscapes"`       // \x escape sequences
	UnicodeEscapes      int      `json:"unicodeEscapes"`   // \u escape sequences
	Base64Strings       int      `json:"base64Strings"`    // Base64 encoded strings
	ObfuscationLevel    string   `json:"obfuscationLevel"` // none, light, moderate, heavy, extreme
	Certainty           int      `json:"certainty"`        // 0-100
}

// Analyze performs comprehensive JavaScript obfuscation analysis of the <script> elements of an
// HTML page
func (d Detector) Analyze(content string) JSObfuscationAnalysis {
	return d.analyzeScripts(d.extractScriptContent(content))
}

// AnalyzeScript performs the same analysis on a response that is JavaScript source as a
// whole, such as a file served as application/javascript, where there are no <script>
// elements to extract.
func (d Detector) AnalyzeScript(source string) JSObfuscationAnalysis {
	if strings.TrimSpace(source) == "" {
		return d.analyzeScripts(nil)
	}
	return d.analyzeScripts([]string{source})
}

// analyzeScripts runs every detector over the given script sources.
func (d Detector) analyzeScripts(scripts []string) JSObfuscationAnalysis {
	analysis := JSObfuscationAnalysis{
		ObfuscationPatterns: []string{},
		SuspiciousPatterns:  []string{},
		MaliciousIndicators: []string{},
		EncodingMethods:     []string{},
		Certainty:           95,
	}

	if len(scripts) == 0 {
		analysis.Certainty = 100
		return analysis
	}

	scriptContent := strings.Join(scripts, "\n")

	// Detect various obfuscation patterns
	d.detectDynamicExecution(&analysis, scriptContent)
	d.detectEncodedStrings(&analysis, scriptContent)
	d.detectCharCodeObfuscation(&analysis, scriptContent)
	d.detectEscapeSequences(&analysis, scriptContent)
	d.detectBase64Encoding(&analysis, scriptContent)
	d.detectSuspiciousPatterns(&analysis, scriptContent)
	d.detectMaliciousIndicators(&analysis, scriptContent)

	// Calculate obfuscation score
	calculateObfuscationScore(&analysis)

	// Determine obfuscation level
	determineObfuscationLevel(&analysis)

	// Check if obfuscation detected
	analysis.HasObfuscation = analysis.ObfuscationScore >= ObfuscationThreshold

	return analysis
}

// extractScriptContent returns the content of the <script> elements the browser runs as
// JavaScript. An element with a src attribute runs the external file and ignores its own
// content; one whose type is not JavaScript (application/ld+json, text/template) is a data
// block the browser never executes.
func (d Detector) extractScriptContent(html string) []string {
	scripts := []string{}
	for _, match := range d.Patterns.Script.FindAllStringSubmatch(html, -1) {
		if strings.TrimSpace(match[2]) == "" {
			continue
		}
		attributes := d.scriptAttributes(match[1])
		if _, external := attributes["src"]; external || !isJavaScriptType(attributes["type"]) {
			continue
		}
		scripts = append(scripts, match[2])
	}
	return scripts
}

// scriptAttributes parses the attributes of a <script> start tag, the first of a repeated
// name winning as in the browser.
func (d Detector) scriptAttributes(tag string) map[string]string {
	attributes := map[string]string{}
	for _, match := range d.Patterns.ScriptAttribute.FindAllStringSubmatch(tag, -1) {
		name := strings.ToLower(match[1])
		if _, seen := attributes[name]; !seen {
			attributes[name] = match[2] + match[3] + match[4]
		}
	}
	return attributes
}

// isJavaScriptType reports whether a script type attribute makes the browser execute the
// element: no type, an empty one, "module" or a JavaScript MIME type.
func isJavaScriptType(scriptType string) bool {
	scriptType = strings.ToLower(strings.TrimSpace(scriptType))
	if scriptType == "" || scriptType == "module" {
		return true
	}
	for _, marker := range []string{"javascript", "ecmascript", "jscript", "livescript"} {
		if strings.Contains(scriptType, marker) {
			return true
		}
	}
	return false
}

// detectDynamicExecution detects eval, Function, and similar dynamic code execution
func (d Detector) detectDynamicExecution(analysis *JSObfuscationAnalysis, content string) {
	patterns := d.Patterns.DynamicExecution

	for patternName, regex := range patterns {
		matches := regex.FindAllString(content, -1)
		count := len(matches)
		if count > 0 {
			analysis.DynamicExecution += count
			analysis.ObfuscationPatterns = append(analysis.ObfuscationPatterns,
				fmt.Sprintf("Dynamic execution: %s used %d times", patternName, count))
		}
	}

	// Detect eval with encoded/obfuscated input
	evalObfuscated := d.Patterns.EvalOfDecoder
	if evalObfuscated.MatchString(content) {
		analysis.MaliciousIndicators = append(analysis.MaliciousIndicators,
			"eval() called with encoded/decoded input - high risk pattern")
		analysis.DynamicExecution += 10 // Heavy weight for this pattern
	}
}

// detectEncodedStrings detects various string encoding methods
func (d Detector) detectEncodedStrings(analysis *JSObfuscationAnalysis, content string) {
	// Detect atob (Base64 decode)
	atobRegex := d.Patterns.Atob
	if matches := atobRegex.FindAllString(content, -1); len(matches) > 0 {
		analysis.EncodedStrings += len(matches)
		analysis.EncodingMethods = append(analysis.EncodingMethods, "Base64 (atob)")
		analysis.ObfuscationPatterns = append(analysis.ObfuscationPatterns,
			fmt.Sprintf("Base64 decoding found %d times", len(matches)))
	}

	// Detect unescape/decodeURI
	unescapeRegex := d.Patterns.Unescape
	if matches := unescapeRegex.FindAllString(content, -1); len(matches) > 0 {
		analysis.EncodedStrings += len(matches)
		analysis.EncodingMethods = append(analysis.EncodingMethods, "URL encoding")
		analysis.ObfuscationPatterns = append(analysis.ObfuscationPatterns,
			fmt.Sprintf("URL decoding found %d times", len(matches)))
	}
}

// detectCharCodeObfuscation detects String.fromCharCode obfuscation
func (d Detector) detectCharCodeObfuscation(analysis *JSObfuscationAnalysis, content string) {
	charCodeRegex := d.Patterns.CharCode
	matches := charCodeRegex.FindAllString(content, -1)

	if len(matches) > 0 {
		analysis.CharCodeUsage = len(matches)
		analysis.EncodingMethods = append(analysis.EncodingMethods, "Character code conversion")
		analysis.ObfuscationPatterns = append(analysis.ObfuscationPatterns,
			fmt.Sprintf("String.fromCharCode used %d times", len(matches)))

		// Detect large character code arrays (strong obfuscation indicator)
		largeArrayRegex := d.Patterns.LargeCharCodeArray
		if largeArrayRegex.MatchString(content) {
			analysis.SuspiciousPatterns = append(analysis.SuspiciousPatterns,
				"Large character code arrays detected - heavy obfuscation")
		}
	}
}

// detectEscapeSequences detects hex and unicode escape sequences
func (d Detector) detectEscapeSequences(analysis *JSObfuscationAnalysis, content string) {
	// Hex escape sequences (\x41\x42...)
	hexEscapeRegex := d.Patterns.HexEscape
	hexMatches := hexEscapeRegex.FindAllString(content, -1)
	if len(hexMatches) > 10 { // Threshold to avoid false positives
		analysis.HexEscapes = len(hexMatches)
		analysis.EncodingMethods = append(analysis.EncodingMethods, "Hex escape sequences")
		analysis.ObfuscationPatterns = append(analysis.ObfuscationPatterns,
			fmt.Sprintf("Hex escape sequences: %d occurrences", len(hexMatches)))
	}

	// Unicode escape sequences (\u0041\u0042...)
	unicodeEscapeRegex := d.Patterns.UnicodeEscape
	unicodeMatches := unicodeEscapeRegex.FindAllString(content, -1)
	if len(unicodeMatches) > 10 { // Threshold to avoid false positives
		analysis.UnicodeEscapes = len(unicodeMatches)
		analysis.EncodingMethods = append(analysis.EncodingMethods, "Unicode escape sequences")
		analysis.ObfuscationPatterns = append(analysis.ObfuscationPatterns,
			fmt.Sprintf("Unicode escape sequences: %d occurrences", len(unicodeMatches)))
	}
}

// detectBase64Encoding detects Base64 encoded strings
func (d Detector) detectBase64Encoding(analysis *JSObfuscationAnalysis, content string) {
	// Look for long Base64-like strings
	base64Regex := d.Patterns.Base64Literal
	matches := base64Regex.FindAllString(content, -1)

	if len(matches) > 0 {
		analysis.Base64Strings = len(matches)
		analysis.EncodingMethods = append(analysis.EncodingMethods, "Base64 encoded strings")
		analysis.ObfuscationPatterns = append(analysis.ObfuscationPatterns,
			fmt.Sprintf("Base64 encoded strings: %d found", len(matches)))
	}
}

// detectSuspiciousPatterns detects patterns commonly associated with obfuscation
func (d Detector) detectSuspiciousPatterns(analysis *JSObfuscationAnalysis, content string) {
	// Excessive string concatenation
	concatRegex := d.Patterns.StringConcat
	if matches := concatRegex.FindAllString(content, -1); len(matches) > 20 {
		analysis.SuspiciousPatterns = append(analysis.SuspiciousPatterns,
			fmt.Sprintf("Excessive string concatenation: %d instances", len(matches)))
	}

	// Bracket notation obfuscation (e.g., window["eval"])
	bracketRegex := d.Patterns.BracketAccess
	if bracketRegex.MatchString(content) {
		analysis.SuspiciousPatterns = append(analysis.SuspiciousPatterns,
			"Bracket notation used to access dangerous functions")
	}

	// Extremely long lines (common in minified/obfuscated code)
	lines := strings.Split(content, "\n")
	longLines := 0
	for _, line := range lines {
		if len(line) > 500 {
			longLines++
		}
	}
	if longLines > 5 {
		analysis.SuspiciousPatterns = append(analysis.SuspiciousPatterns,
			fmt.Sprintf("Extremely long code lines: %d lines over 500 characters", longLines))
	}

	// Hexadecimal or octal number arrays
	if d.Patterns.HexArray.MatchString(content) {
		analysis.SuspiciousPatterns = append(analysis.SuspiciousPatterns,
			"Hexadecimal number arrays detected")
	}
}

// detectMaliciousIndicators detects patterns strongly associated with malicious code
func (d Detector) detectMaliciousIndicators(analysis *JSObfuscationAnalysis, content string) {
	contentLower := strings.ToLower(content)

	// Multiple layers of encoding
	multilayerRegex := d.Patterns.MultilayerDecode
	if multilayerRegex.MatchString(content) {
		analysis.MaliciousIndicators = append(analysis.MaliciousIndicators,
			"Multiple layers of encoding detected - strong obfuscation")
	}

	// Self-modifying code: decoded markup written into the page
	if matched, _ := regexp.MatchString(`document\.write\s*\(\s*(?:unescape|atob|String\.fromCharCode)`, content); matched {
		analysis.MaliciousIndicators = append(analysis.MaliciousIndicators,
			"Self-modifying code: document.write with decoded content")
	}

	// Code handed to a timer as a string, which the browser evaluates like eval()
	if d.matchesDynamic("setTimeout", content) || d.matchesDynamic("setInterval", content) {
		analysis.MaliciousIndicators = append(analysis.MaliciousIndicators,
			"String passed to setTimeout/setInterval - code executed from a string")
	}

	// eval chains
	if matched, _ := regexp.MatchString(`eval\s*\([^)]*eval\s*\(`, content); matched {
		analysis.MaliciousIndicators = append(analysis.MaliciousIndicators,
			"Nested eval() calls - possible code injection")
	}

	// Suspicious keywords, but only where the page also runs code built from a string. The
	// keyword alone means nothing, and next to a plain atob() it is ordinary code (a JWT
	// "payload"); in code executed from a string it speaks to intent. A keyword counts as a
	// whole word, so "exec" is not found in "execCommand". Reported once.
	if analysis.DynamicExecution > 0 {
		for _, keyword := range d.Patterns.SuspiciousKeywords {
			if SiteTests.ContainsStandaloneToken(contentLower, strings.ToLower(keyword)) {
				analysis.MaliciousIndicators = append(analysis.MaliciousIndicators,
					fmt.Sprintf("Suspicious keyword '%s' found in obfuscated context", keyword))
				break
			}
		}
	}

	// Code that appears to decrypt itself
	if d.Patterns.SelfDecryptLoop.MatchString(content) {
		if analysis.EncodedStrings > 0 {
			analysis.MaliciousIndicators = append(analysis.MaliciousIndicators,
				"Possible self-decrypting code detected")
		}
	}
}

// matchesDynamic reports whether the named dynamic-execution pattern matches, false when the
// pattern set does not define it.
func (d Detector) matchesDynamic(name string, content string) bool {
	pattern, defined := d.Patterns.DynamicExecution[name]
	return defined && pattern.MatchString(content)
}
