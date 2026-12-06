package modules

import (
	"html"
	"net/url"
	"regexp"
	"strings"
)

// MarkupPatterns are the compiled expressions icon declarations are extracted with.
type MarkupPatterns struct {
	Comment   *regexp.Regexp
	Script    *regexp.Regexp
	LinkTag   *regexp.Regexp
	BaseTag   *regexp.Regexp
	Attribute *regexp.Regexp
}

// IconDeclaration is one <link> element that declares a page icon, as written in the markup.
type IconDeclaration struct {
	Rel  string
	Href string
}

// Extractor finds icon declarations and the document base URL in a page.
type Extractor struct {
	Patterns      MarkupPatterns
	IconRelations map[string]bool
}

// Declarations returns every icon declaration in the page, in document order. Commented out
// markup, and markup quoted inside a script, are ignored because the browser does not parse
// them as elements.
func (e Extractor) Declarations(body string) []IconDeclaration {
	body = e.markup(body)

	declarations := []IconDeclaration{}
	for _, tag := range e.Patterns.LinkTag.FindAllString(body, -1) {
		attributes := e.attributes(tag)
		rel := strings.ToLower(strings.Join(strings.Fields(attributes["rel"]), " "))
		href := strings.TrimSpace(attributes["href"])
		if href == "" || !e.declaresIcon(rel) {
			continue
		}
		declarations = append(declarations, IconDeclaration{Rel: rel, Href: href})
	}
	return declarations
}

// BaseURL returns the URL relative icon references resolve against: the first <base> element
// that has an href, as the browser takes it, and the page's own address when there is none. A
// <base> carrying only a target does not change where references resolve.
func (e Extractor) BaseURL(body string, page *url.URL) *url.URL {
	for _, tag := range e.Patterns.BaseTag.FindAllString(e.markup(body), -1) {
		href, declared := e.attributes(tag)["href"]
		if !declared {
			continue
		}
		base, err := url.Parse(strings.TrimSpace(href))
		if err != nil {
			return page
		}
		return page.ResolveReference(base)
	}
	return page
}

// markup returns the page without comments and script contents, the parts whose tags the
// browser does not treat as elements.
func (e Extractor) markup(body string) string {
	body = e.Patterns.Comment.ReplaceAllString(body, "")
	if e.Patterns.Script != nil {
		body = e.Patterns.Script.ReplaceAllString(body, "")
	}
	return body
}

// declaresIcon reports whether any token of a rel attribute names an icon.
func (e Extractor) declaresIcon(rel string) bool {
	for _, token := range strings.Fields(rel) {
		if e.IconRelations[token] {
			return true
		}
	}
	return false
}

// attributes parses the attributes of one tag into lowercased names mapped to unescaped values.
// The first occurrence of a repeated attribute wins, which is how browsers resolve one.
func (e Extractor) attributes(tag string) map[string]string {
	attributes := map[string]string{}
	for _, match := range e.Patterns.Attribute.FindAllStringSubmatch(tag, -1) {
		name := strings.ToLower(match[1])
		if _, seen := attributes[name]; seen {
			continue
		}
		attributes[name] = html.UnescapeString(match[2] + match[3] + match[4])
	}
	return attributes
}
