package CSPTest

import (
	"Engine-AntiGinx/App/SiteTests"
	"html"
	"net/http"
	"regexp"
	"strings"
)

// Where a policy came from.
const (
	sourceHeader = "header"
	sourceMeta   = "meta"
)

// policy is one Content-Security-Policy the browser enforces on the page.
type policy struct {
	value  string
	source string
}

var (
	// Comments and scripts are stripped first: a <meta> inside them is not markup the browser
	// acts on
	commentPattern = regexp.MustCompile(`(?s)<!--.*?-->`)
	scriptPattern  = regexp.MustCompile(`(?is)<script\b.*?</script\s*>`)
	metaPattern    = regexp.MustCompile(`(?is)<meta\b[^>]*>`)
	attrPattern    = regexp.MustCompile(`(?is)([a-z-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))`)
)

// collectPolicies returns every policy the browser enforces: each Content-Security-Policy
// header, where one header line may carry several policies separated by commas, and each
// <meta http-equiv="Content-Security-Policy"> element of the page.
func collectPolicies(header http.Header, body []byte) []policy {
	policies := []policy{}
	for _, value := range header.Values("Content-Security-Policy") {
		for _, part := range SiteTests.SplitHeaderList(value, ",") {
			policies = append(policies, policy{value: part, source: sourceHeader})
		}
	}
	for _, value := range metaPolicies(body) {
		policies = append(policies, policy{value: value, source: sourceMeta})
	}
	return policies
}

// metaPolicies returns the content of each <meta http-equiv="Content-Security-Policy"> element.
func metaPolicies(body []byte) []string {
	page := string(body[:min(len(body), maxScannedBody)])
	page = commentPattern.ReplaceAllString(page, "")
	page = scriptPattern.ReplaceAllString(page, "")

	values := []string{}
	for _, tag := range metaPattern.FindAllString(page, -1) {
		attributes := map[string]string{}
		for _, match := range attrPattern.FindAllStringSubmatch(tag, -1) {
			name := strings.ToLower(match[1])
			if _, seen := attributes[name]; !seen {
				attributes[name] = html.UnescapeString(match[2] + match[3] + match[4])
			}
		}
		if strings.EqualFold(strings.TrimSpace(attributes["http-equiv"]), "content-security-policy") && strings.TrimSpace(attributes["content"]) != "" {
			values = append(values, attributes["content"])
		}
	}
	return values
}
