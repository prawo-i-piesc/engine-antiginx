// Package modules holds the stage implementations of the Sitemap Security Analysis test.
// It is used by its own core.go and nothing else.
package modules

import (
	"Engine-AntiGinx/App/SSRF"
	"Engine-AntiGinx/App/SiteTests"
	"Engine-AntiGinx/App/SiteTests/SensitivePaths"
	"bytes"
	"compress/gzip"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Fetcher retrieves a target's sitemap and reports what it exposes.
type Fetcher struct {
	DangerousPatterns SensitivePaths.Matcher
	Timeout           time.Duration
	MaxBodyBytes      int64
	// MaxChildSitemaps is how many sitemaps of a sitemap index are read, and
	// ChildConcurrency how many of them at a time.
	MaxChildSitemaps int
	ChildConcurrency int
}

// SitemapPath is one URL declared in the sitemap whose path matched a dangerous pattern.
type SitemapPath struct {
	URL      string `json:"url"`
	Pattern  string `json:"pattern"`
	Category string `json:"category"`
}

// SitemapAnalysis represents the comprehensive analysis results of sitemap.xml for dangerous
// path exposure.
type SitemapAnalysis struct {
	SitemapAccessible bool          `json:"sitemap_accessible"`
	SitemapIndex      bool          `json:"sitemap_index"`    // Whether /sitemap.xml is an index of further sitemaps
	SitemapsRead      int           `json:"sitemaps_read"`    // Sitemap files whose URLs were analysed
	SitemapsSkipped   int           `json:"sitemaps_skipped"` // Sitemaps of the index left unread: over the limit, on another site or unreachable
	TotalURLs         int           `json:"total_urls"`
	DangerousPaths    []SitemapPath `json:"dangerous_paths"`
	TotalDangerous    int           `json:"total_dangerous"`
}

var (
	// locPattern matches <loc>URL</loc> tags, allowing newlines inside <loc> content.
	locPattern = regexp.MustCompile(`(?s)<loc>(.*?)</loc>`)
	// cdataPattern unwraps a <loc> written as <![CDATA[...]]>.
	cdataPattern = regexp.MustCompile(`(?s)^<!\[CDATA\[(.*)\]\]>$`)
	// Root elements of a sitemap and of a sitemap index (sitemaps.org protocol).
	urlsetPattern       = regexp.MustCompile(`<(?:[A-Za-z0-9_-]+:)?urlset[\s>]`)
	sitemapIndexPattern = regexp.MustCompile(`<(?:[A-Za-z0-9_-]+:)?sitemapindex[\s>]`)
)

// Analyze fetches and analyzes the sitemap.xml file for dangerous path exposures. When it is
// a sitemap index, as WordPress, Yoast and Shopify publish, the URLs are in the sitemaps it
// lists, so those are read in its place.
func (f Fetcher) Analyze(baseUrl string) SitemapAnalysis {
	analysis := SitemapAnalysis{DangerousPaths: []SitemapPath{}}
	client := SSRF.NewClient(f.Timeout)

	root, ok := f.fetchSitemap(client, baseUrl+"/sitemap.xml")
	if !ok {
		return analysis
	}
	analysis.SitemapAccessible = true

	locations := extractUrlsFromSitemap(root.body)
	if !root.index {
		analysis.SitemapsRead = 1
		return f.match(locations, analysis)
	}

	// Only sitemaps of the scanned site are read, and only up to the limit; a nested index is
	// not followed, as the protocol does not allow one
	analysis.SitemapIndex = true
	children := []string{}
	for _, location := range locations {
		child, err := root.url.Parse(location)
		if err != nil || SiteTests.SiteDomain(child.Hostname()) != SiteTests.SiteDomain(root.url.Hostname()) || len(children) >= f.MaxChildSitemaps {
			analysis.SitemapsSkipped++
			continue
		}
		children = append(children, child.String())
	}

	pages := SiteTests.ProbeAll(children, f.ChildConcurrency, func(location string) ([]string, bool) {
		child, ok := f.fetchSitemap(client, location)
		if !ok || child.index {
			return nil, false
		}
		return extractUrlsFromSitemap(child.body), true
	})
	analysis.SitemapsRead = len(pages)
	analysis.SitemapsSkipped += len(children) - len(pages)

	urls := []string{}
	for _, page := range pages {
		urls = append(urls, page...)
	}
	return f.match(urls, analysis)
}

// sitemapFile is one fetched sitemap or sitemap index.
type sitemapFile struct {
	body  string
	index bool
	url   *url.URL
}

// fetchSitemap fetches one sitemap file, gzip-compressed or not. A response that is not a
// sitemap, such as the HTML page a catch-all route serves for any path, is not one.
func (f Fetcher) fetchSitemap(client *http.Client, location string) (sitemapFile, bool) {
	page, err := SiteTests.Fetch(client, location, f.MaxBodyBytes)
	if err != nil || page.Status != http.StatusOK {
		return sitemapFile{}, false
	}

	body := page.Body
	if bytes.HasPrefix(body, []byte{0x1f, 0x8b}) {
		reader, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return sitemapFile{}, false
		}
		if body, err = io.ReadAll(io.LimitReader(reader, f.MaxBodyBytes)); err != nil {
			return sitemapFile{}, false
		}
	}

	content := string(body)
	switch {
	case sitemapIndexPattern.MatchString(content):
		return sitemapFile{body: content, index: true, url: page.URL}, true
	case urlsetPattern.MatchString(content):
		return sitemapFile{body: content, url: page.URL}, true
	}
	return sitemapFile{}, false
}

// match checks every declared URL against the dangerous patterns and fills in the analysis.
// Each URL is reported once, under its most specific pattern.
func (f Fetcher) match(urls []string, analysis SitemapAnalysis) SitemapAnalysis {
	analysis.TotalURLs = len(urls)

	seen := map[string]struct{}{}
	for _, declared := range urls {
		if _, repeated := seen[declared]; repeated {
			continue
		}
		seen[declared] = struct{}{}

		pattern, category, ok := f.DangerousPatterns.Best(urlPath(declared))
		if !ok {
			continue
		}
		analysis.DangerousPaths = append(analysis.DangerousPaths, SitemapPath{
			URL:      declared,
			Pattern:  pattern,
			Category: category,
		})
	}
	analysis.TotalDangerous = len(analysis.DangerousPaths)
	return analysis
}

// urlPath is the path of a declared URL, so the hostname cannot match a pattern the way
// test.example.com would match /test. A value that is not an absolute URL is matched as is.
func urlPath(declared string) string {
	parsed, err := url.Parse(declared)
	if err != nil || parsed.Host == "" {
		return declared
	}
	return parsed.EscapedPath()
}

// extractUrlsFromSitemap extracts the distinct URL entries from sitemap XML content, in the
// order they are declared.
func extractUrlsFromSitemap(content string) []string {
	urls := []string{}
	seen := map[string]bool{}

	for _, match := range locPattern.FindAllStringSubmatch(content, -1) {
		locValue := strings.TrimSpace(match[1])
		if unwrapped := cdataPattern.FindStringSubmatch(locValue); unwrapped != nil {
			locValue = strings.TrimSpace(unwrapped[1])
		} else {
			locValue = html.UnescapeString(locValue)
		}
		if locValue != "" && !seen[locValue] {
			seen[locValue] = true
			urls = append(urls, locValue)
		}
	}

	return urls
}

// EvaluateThreat grades what the sitemap lets an attacker do: a dangerous path it declares
// is handed to search engines to index, so anyone can find it with a search. That is Low,
// however many there are; the count is reported, not graded.
func EvaluateThreat(analysis SitemapAnalysis) SiteTests.ThreatLevel {
	if !analysis.SitemapAccessible || analysis.TotalDangerous == 0 {
		return SiteTests.None
	}
	return SiteTests.Low
}

// Describe creates a human-readable description of the sitemap analysis.
func Describe(analysis SitemapAnalysis) string {
	if !analysis.SitemapAccessible {
		return "Sitemap.xml is not accessible or does not exist - unable to analyze for dangerous path exposure. This is acceptable for security, but may impact SEO."
	}

	scope := ""
	if analysis.SitemapIndex {
		scope = fmt.Sprintf(" in the %d sitemaps of the sitemap index", analysis.SitemapsRead)
		if analysis.SitemapsSkipped > 0 {
			scope += fmt.Sprintf(" (%d more not read)", analysis.SitemapsSkipped)
		}
	}

	if analysis.TotalDangerous == 0 {
		return fmt.Sprintf("Sitemap.xml is secure - no dangerous paths detected among %d URLs%s. The sitemap properly excludes administrative interfaces, API endpoints, and sensitive areas from search engine indexing.",
			analysis.TotalURLs, scope)
	}

	// Group dangerous paths by category, keeping the sitemap's order within each
	categoryGroups := make(map[string][]string)
	for _, path := range analysis.DangerousPaths {
		categoryGroups[path.Category] = append(categoryGroups[path.Category], path.URL)
	}
	categories := make([]string, 0, len(categoryGroups))
	for category := range categoryGroups {
		categories = append(categories, category)
	}
	sort.Strings(categories)

	description := fmt.Sprintf("Sitemap.xml exposes %d dangerous paths that should not be indexed by search engines (out of %d total URLs%s):\n\n",
		analysis.TotalDangerous, analysis.TotalURLs, scope)

	return description + SiteTests.DescribeGroups(categoryGroups, "exposed", 3)
}
