package SensitiveFilesTest

import (
	"Engine-AntiGinx/App/SiteTests"
	"Engine-AntiGinx/App/SiteTests/SensitivePaths"
	"testing"
)

func TestBuildCandidatesCoversSharedList(t *testing.T) {
	if len(candidates) != len(SensitivePaths.Files) {
		t.Fatalf("got %d candidates, want %d (the shared list)", len(candidates), len(SensitivePaths.Files))
	}

	seen := map[string]bool{}
	for _, candidate := range candidates {
		if candidate.Path == "" || candidate.Category == "" {
			t.Errorf("candidate with empty field: %+v", candidate)
		}
		if seen[candidate.Path] {
			t.Errorf("%s appears twice in the shared list", candidate.Path)
		}
		seen[candidate.Path] = true
	}
}

func TestEverySharedCategoryHasASeverity(t *testing.T) {
	for _, file := range SensitivePaths.Files {
		if severityFor(file.Category) == SiteTests.None {
			t.Errorf("category %q (used by %s) maps to no severity", file.Category, file.Path)
		}
	}
}

// Every file marked as an HTML page is one the shared list actually requests.
func TestHTMLFilesAreInTheSharedList(t *testing.T) {
	listed := map[string]bool{}
	for _, file := range SensitivePaths.Files {
		listed[file.Path] = true
	}
	for path := range htmlFiles {
		if !listed[path] {
			t.Errorf("%s is marked as an HTML page but is not in the shared list", path)
		}
	}
}
