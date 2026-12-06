# HSTS Header Analysis

Checks whether the site instructs browsers to refuse plaintext connections to it in future. Serving a page over HTTPS protects that one request; HSTS is what protects the next one, including the very first navigation a user types without a scheme.

|  |  |
|---|---|
| **Test ID** | `hsts` |
| **Phase** | Response — reads the fetched page; it is the only phase skipped when the main request fails |
| **Category** | Encryption |

```bash
go run ./App/main.go test --target example.com --tests hsts
```

## What it checks

- Presence and syntactic validity of `Strict-Transport-Security`.
- The `max-age` directive and whether it is long enough to survive between visits.
- `includeSubDomains`, without which a single unprotected subdomain undoes the policy.
- `preload`, which moves the guarantee into the browser itself so even the first visit is protected.

## How it works

1. Read `Strict-Transport-Security` from the response.
2. Split it on `;` into directives, as RFC 6797 section 6.1 defines them: names compared
   case-insensitively, whitespace around them ignored, and a value that may be quoted
   (`max-age="31536000"`). Directives are matched by name, so `x-preloaded` is not `preload`.
3. Parse `max-age`. A header whose `max-age` is absent, zero or unparseable is graded like a
   missing header, because browsers discard it entirely while the site's operators
   believe it is in force.
4. A header that gives a directive twice is invalid, and browsers ignore it entirely, so it
   is graded Low and its `duplicate_directives` are reported.
5. Note whether `includeSubDomains` and `preload` are present.
6. Grade `max-age` against two thresholds — one year and six months — and raise the grade
   for each of the two flags.

A browser ignores the header on a page served over plain HTTP (RFC 6797 section 8.1),
because an attacker on the network could forge it there. A header on a page that ended up on
`http://` is therefore graded Low whatever it says, and reported with `ignored_over_http`.
The engine starts the scan on `http://` when this test is selected, so a site that redirects
to HTTPS is graded on the header its HTTPS page sends.

The one-year threshold is not arbitrary: it is the minimum the browser preload lists
require, so anything shorter cannot be preloaded even if the directive is present.

## What it reports

| Key | Meaning |
|---|---|
| `max_age` | The parsed `max-age` in seconds, `0` when absent or unparseable |
| `include_subdomains` | Whether the directive covers subdomains |
| `preload` | Whether the policy asks to be built into browsers |
| `directives` | `includeSubDomains` and `preload`, when present |
| `duplicate_directives` | Directives given more than once, which make browsers ignore the header |
| `ignored_over_http` | The header came on a page served over plain HTTP, where browsers ignore it |

## How the verdict is reached

| Level | When |
|---|---|
| **None** | `max-age` ≥ 1 year, `includeSubDomains` and `preload` |
| **Info** | `max-age` ≥ 1 year with `includeSubDomains`, or `max-age` ≥ 6 months |
| **Low** | No header; a header browsers ignore — `max-age` missing, zero or unparseable, a repeated directive, or the page served over plain HTTP; or `max-age` shorter than 6 months |

Calibrated to OWASP ZAP alert 10035 (Strict-Transport-Security header, Low); see the SiteTests overview for the severity scale.

## Files

| File | Holds |
|---|---|
| `config.go` | What tunes it: identity constants, thresholds and confidence levels. |
| `core.go` | The test itself: `New()`, the `HSTSAnalysis` it reports as metadata, the analyze, evaluate and describe stages it plugs into the shared `SiteTests.HeaderTest`, and the check that the page was served over HTTPS. |
| `core_test.go` | Unit tests for grading and descriptions across valid, weak, invalid and missing values. |

---

The shared framework and test conventions are described in the [SiteTests overview](../README.md).
