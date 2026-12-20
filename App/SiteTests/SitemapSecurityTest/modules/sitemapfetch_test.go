package modules

import (
	"Engine-AntiGinx/App/SSRF"
	"Engine-AntiGinx/App/SiteTests"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var testFetcher = Fetcher{
	DangerousPatterns: map[string]string{
		`/admin`:    "Administrative Interface",
		`/api`:      "API Endpoint",
		`/api-docs`: "API Documentation",
		`/test`:     "Development Path",
		`/backup`:   "Backup Location",
	},
	Timeout:          2 * time.Second,
	MaxBodyBytes:     1024 * 1024,
	MaxChildSitemaps: 2,
	ChildConcurrency: 2,
}

func TestMatchUsesPathAndMostSpecificPattern(t *testing.T) {
	analysis := testFetcher.match([]string{
		"https://example.com/api-docs/index.html",
		"https://test.example.com/blog",
		"https://example.com/testimonials",
		"https://example.com/admin/",
		"https://example.com/admin/",
	}, SitemapAnalysis{DangerousPaths: []SitemapPath{}})

	if analysis.TotalURLs != 5 || analysis.TotalDangerous != 2 {
		t.Fatalf("got %d URLs / %d dangerous, want 5 / 2: %+v", analysis.TotalURLs, analysis.TotalDangerous, analysis.DangerousPaths)
	}
	if got := analysis.DangerousPaths[0]; got.Pattern != "/api-docs" || got.Category != "API Documentation" {
		t.Errorf("/api-docs/ matched as %+v, want the /api-docs pattern", got)
	}
	if got := analysis.DangerousPaths[1].URL; got != "https://example.com/admin/" {
		t.Errorf("second finding is %q, want the admin URL reported once", got)
	}
}

func TestMetadataSerializes(t *testing.T) {
	analysis := testFetcher.match([]string{"https://example.com/backup/db.zip"}, SitemapAnalysis{SitemapAccessible: true})
	encoded, err := json.Marshal(analysis)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"sitemap_accessible":true`, `"total_urls":1`, `"total_dangerous":1`, `"category":"Backup Location"`} {
		if !strings.Contains(string(encoded), key) {
			t.Errorf("metadata %s lacks %s", encoded, key)
		}
	}
}

func TestAnalyzeFetchesSitemap(t *testing.T) {
	t.Setenv(SSRF.AllowPrivateEnv, "true")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/sitemap.xml" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`<urlset><url><loc>
			https://example.com/admin/login
		</loc></url><url><loc>https://example.com/about</loc></url></urlset>`))
	}))
	defer server.Close()

	analysis := testFetcher.Analyze(server.URL)
	if !analysis.SitemapAccessible || analysis.TotalURLs != 2 || analysis.TotalDangerous != 1 {
		t.Fatalf("got %+v, want an accessible sitemap with 2 URLs and 1 dangerous path", analysis)
	}
}

// A sitemap that declares dangerous paths is Low however many it declares: the count is
// reported, not graded.
func TestEvaluateThreatIgnoresCount(t *testing.T) {
	for _, count := range []int{1, 3, 11} {
		if got := EvaluateThreat(SitemapAnalysis{SitemapAccessible: true, TotalDangerous: count}); got != SiteTests.Low {
			t.Errorf("%d dangerous paths graded %v, want Low", count, got)
		}
	}
	if got := EvaluateThreat(SitemapAnalysis{SitemapAccessible: true}); got != SiteTests.None {
		t.Errorf("clean sitemap graded %v, want None", got)
	}
	if got := EvaluateThreat(SitemapAnalysis{TotalDangerous: 20}); got != SiteTests.None {
		t.Errorf("inaccessible sitemap graded %v, want None", got)
	}
}

func TestDescribeIsStable(t *testing.T) {
	analysis := testFetcher.match([]string{
		"https://example.com/test/a", "https://example.com/admin/", "https://example.com/backup/x",
	}, SitemapAnalysis{SitemapAccessible: true})
	first := Describe(analysis)
	for range 20 {
		if Describe(analysis) != first {
			t.Fatal("description changed between runs")
		}
	}
	if strings.Index(first, "Administrative") > strings.Index(first, "Backup") {
		t.Errorf("categories not sorted:\n%s", first)
	}
}

func TestExtractUnwrapsCDATAAndEntities(t *testing.T) {
	got := extractUrlsFromSitemap(`<urlset><url><loc><![CDATA[https://example.com/a?x=1&y=2]]></loc></url>
		<url><loc>https://example.com/b?x=1&amp;y=2</loc></url></urlset>`)
	if len(got) != 2 || got[0] != "https://example.com/a?x=1&y=2" || got[1] != "https://example.com/b?x=1&y=2" {
		t.Errorf("got %q", got)
	}
}

// The children of a sitemap index are read up to the limit, gzip-compressed or not; a nested
// index and a child on another site are not followed.
func TestAnalyzeFollowsSitemapIndex(t *testing.T) {
	t.Setenv(SSRF.AllowPrivateEnv, "true")
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	_, _ = writer.Write([]byte(`<urlset><url><loc>https://example.com/backup/site.zip</loc></url></urlset>`))
	_ = writer.Close()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sitemap.xml":
			_, _ = w.Write([]byte(`<sitemapindex>
				<sitemap><loc>https://elsewhere.example/sitemap.xml</loc></sitemap>
				<sitemap><loc>/pages.xml.gz</loc></sitemap>
				<sitemap><loc>/nested.xml</loc></sitemap>
				<sitemap><loc>/over-the-limit.xml</loc></sitemap>
			</sitemapindex>`))
		case "/pages.xml.gz":
			_, _ = w.Write(compressed.Bytes())
		case "/nested.xml":
			_, _ = w.Write([]byte(`<sitemapindex><sitemap><loc>/deeper.xml</loc></sitemap></sitemapindex>`))
		default:
			_, _ = w.Write([]byte(`<urlset><url><loc>https://example.com/admin/</loc></url></urlset>`))
		}
	}))
	defer server.Close()

	analysis := testFetcher.Analyze(server.URL)
	if !analysis.SitemapIndex || analysis.SitemapsRead != 1 || analysis.SitemapsSkipped != 3 {
		t.Fatalf("index read as %+v, want 1 sitemap read and 3 skipped", analysis)
	}
	if analysis.TotalURLs != 1 || analysis.TotalDangerous != 1 || analysis.DangerousPaths[0].Category != "Backup Location" {
		t.Errorf("got %+v, want the backup URL from the compressed sitemap", analysis)
	}
}
