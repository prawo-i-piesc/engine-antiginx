package CSPTest

// Identity of the test.
const (
	TestId          = "csp"
	TestName        = "Content Security Policy Analysis"
	TestDescription = "Analyzes Content-Security-Policy header configuration to assess protection against XSS, injection attacks, and resource loading security"
	TestCategory    = "Headers"
)

// Policy strength scoring: points per recommended directive present, the bonuses for a strict
// script and object policy, and the penalty per unsafe value. Eight directives and both
// bonuses make 100.
const (
	directivePoints    = 10
	strictScriptBonus  = 10
	noObjectBonus      = 10
	unsafeValuePenalty = 15
)

// criticalStrengthCap is the highest strength a policy with a critical vulnerability can
// score, below the weak band.
const criticalStrengthCap = 19

// maxScannedBody is how much of the page is searched for a <meta> policy, which browsers
// honour only in the document head.
const maxScannedBody = 1 << 20

// missingDescription explains the verdict when the response carries no Content-Security-Policy header.
const missingDescription = "Missing Content-Security-Policy header - site vulnerable to XSS attacks, data injection, and other script-based vulnerabilities. Implement CSP to restrict resource loading and script execution."

// reportOnlyNote is added to the missing verdict when the page sends only a report-only policy.
const reportOnlyNote = " A Content-Security-Policy-Report-Only header is present, but it only reports violations and blocks nothing."

// Certainty of every verdict: the policy is read as the browser reads it, not inferred.
const Certainty = 100
