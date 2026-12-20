package ReferrerPolicyTest

import (
	"html"
	"regexp"
	"strings"
)

// Where the effective policy comes from.
const (
	sourceHeader = "header"
	sourceMeta   = "meta"
)

var (
	// Comments and scripts are stripped first: a <meta> inside them is not markup the browser
	// acts on
	commentPattern = regexp.MustCompile(`(?s)<!--.*?-->`)
	scriptPattern  = regexp.MustCompile(`(?is)<script\b.*?</script\s*>`)
	metaPattern    = regexp.MustCompile(`(?is)<meta\b[^>]*>`)
	attrPattern    = regexp.MustCompile(`(?is)([a-z-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))`)
)

// metaPolicies returns the content of each <meta name="referrer"> element of the page, in
// page order. An element without content sets nothing and is left out.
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
		if strings.EqualFold(strings.TrimSpace(attributes["name"]), "referrer") && strings.TrimSpace(attributes["content"]) != "" {
			values = append(values, attributes["content"])
		}
	}
	return values
}
