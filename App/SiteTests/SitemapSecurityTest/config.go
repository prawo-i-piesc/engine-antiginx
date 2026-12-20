package SitemapSecurityTest

import "time"

// Identity of the test.
const (
	TestId          = "sitemap"
	TestName        = "Sitemap Security Analysis"
	TestDescription = "Analyzes sitemap.xml for dangerous paths that should not be exposed to search engines"
	TestCategory    = "App-Configuration"
)

// Retrieval limits.
const (
	// FetchTimeout bounds the whole sitemap request, redirects included.
	FetchTimeout = 30 * time.Second
	// MaxBodyBytes is how much of the sitemap is read. The sitemap protocol caps a file at
	// 50 MiB uncompressed, but the URLs that matter sit in the first few, and a bound keeps a
	// hostile target from streaming an endless body.
	MaxBodyBytes = 10 * 1024 * 1024
)

// A sitemap index lists further sitemaps: at most MaxChildSitemaps of them are read,
// ChildConcurrency at a time, so a site with thousands of sitemaps cannot stretch the scan.
const (
	MaxChildSitemaps = 20
	ChildConcurrency = 4
)

// Certainty reported with every result. Matching is by path fragment, so a hit is very
// likely, but not certain, to point at something sensitive.
const Certainty = 90
