# Referrer-Policy Header Analysis

Reports how much of the current URL the browser hands to the sites a user navigates to. URLs routinely carry session tokens, reset links and account identifiers, and the default policy leaks the full one to every third party a page links to or loads a resource from.

|  |  |
|---|---|
| **Test ID** | `referrer-policy` |
| **Phase** | Response — reads the fetched page; it is the only phase skipped when the main request fails |
| **Category** | Headers |

```bash
go run ./App/main.go test --target example.com --tests referrer-policy
```

## What it checks

- Presence of `Referrer-Policy` and whether its value is a token browsers actually recognise.
- How much the declared policy leaks: the full URL, the origin only, or nothing.
- Whether the policy holds across a downgrade from HTTPS to HTTP.

## How it works

1. Read every `Referrer-Policy` line, joined as one list, and split it on `,` — the header
   may list several policies as a fallback chain for browsers that do not understand the
   newest token.
2. Discard tokens that are not in the recognised set; a browser that meets one ignores it.
3. The effective policy is the last recognised token, which is how browsers resolve the
   chain.
4. Each `<meta name="referrer">` element of the page then replaces it, as the browser applies
   them after the header; comments and scripts are stripped first, and the legacy keywords
   `never`, `default`, `always` and `origin-when-crossorigin` are read as `no-referrer`,
   `strict-origin-when-cross-origin`, `unsafe-url` and `origin-when-cross-origin`.
5. Grade that policy by how much of the URL it lets through, and to whom. Only the applied
   policy counts: an `unsafe-url` earlier in the list is never used and is not warned about.

A page with neither the header nor a `<meta>` policy, or with only unrecognised values, is graded as the browser default:
current browsers apply `strict-origin-when-cross-origin`, so nothing leaks and the finding
is Info (older browsers used `no-referrer-when-downgrade`).

## What it reports

| Key | Meaning |
|---|---|
| `raw_header` | The header as received, every line joined |
| `policies` | Every recognised header token |
| `policy_count` | How many were listed |
| `meta_policies` | Policies set by `<meta name="referrer">`, in page order |
| `effective_policy` | The token a browser will actually apply |
| `policy_source` | Where it comes from: `header` or `meta` |
| `invalid_policies` | Tokens no browser recognises |
| `has_unsafe` | Whether `unsafe-url` appears |

## How the verdict is reached

| Level | When |
|---|---|
| **None** | `strict-origin-when-cross-origin`, `strict-origin`, `same-origin` (nothing sent to other origins) or `no-referrer` |
| **Info** | `origin-when-cross-origin` or `origin`; or no header, or only values no browser recognises — current browsers then apply `strict-origin-when-cross-origin`, so nothing leaks |
| **Low** | `unsafe-url`, or `no-referrer-when-downgrade`, the default of older browsers; both send the full URL to other sites |

Calibrated to OWASP ZAP passive scan rule 200005-16 (Referrer-Policy, Low); see the SiteTests overview for the severity scale.

## Files

| File | Holds |
|---|---|
| `config.go` | What tunes it: identity constants, thresholds and confidence levels. |
| `core.go` | The test itself: `New()`, the `ReferrerPolicyAnalysis` it reports as metadata, and the analyze, evaluate and describe stages. It keeps its own `RunTest` rather than `SiteTests.HeaderTest`, because the policy may also come from the page. |
| `meta.go` | Reads `<meta name="referrer">` elements from the page. |
| `data.go` | The policy tokens the header is allowed to carry, and the legacy `<meta>` keywords. A header naming anything else is not a weak policy but a broken one: browsers ignore an unrecognised token and fall back to their default. |
| `core_test.go` | Unit tests for grading and descriptions across valid, weak, invalid and missing values. |

---

The shared framework and test conventions are described in the [SiteTests overview](../README.md).
