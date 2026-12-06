# Content Security Policy Analysis

Judges the policy that decides what a page is allowed to load and execute. CSP is the last line of defence against injected script: when everything else has failed and an attacker's markup is already on the page, a strict policy is what stops it from running.

|  |  |
|---|---|
| **Test ID** | `csp` |
| **Phase** | Response — reads the fetched page; it is the only phase skipped when the main request fails |
| **Category** | Headers |

```bash
go run ./App/main.go test --target example.com --tests csp
```

## What it checks

- Every policy the page enforces: each `Content-Security-Policy` header (one header line may
  carry several policies separated by commas) and each `<meta http-equiv="Content-Security-Policy">`
  element. `Content-Security-Policy-Report-Only` blocks nothing, so on its own it counts as no policy.
- Values that hand back the capability the directive was meant to remove: `'unsafe-inline'`,
  `'unsafe-eval'`, the `*` wildcard, and in the directives that load code the `http:`, `https:`
  and `data:` schemes, which admit any host.
- Whether an unsafe value actually reaches scripts, rather than sitting anywhere in the policy.
- Values browsers ignore, which are reported but neither penalised nor treated as critical.
- Directives a policy is expected to set and does not.

## How it works

1. Collect the policies, from the headers and from `<meta>` elements outside comments and
   scripts. A `<meta>` policy cannot set `frame-ancestors`, `report-uri` or `sandbox`, so
   those are dropped from it, as browsers drop them.
2. Split each policy on `;` into directives, and each directive into its name and values.
3. Resolve inheritance. `script-src`, `object-src` and `style-src` take their sources from
   `default-src` when the policy leaves them out, so the directive that governs scripts is
   `script-src` if set and `default-src` otherwise; likewise for plugins.
4. Set aside the values browsers ignore:
   - `'unsafe-inline'` next to a nonce or hash, kept only for browsers too old to know nonces,
   - `'unsafe-inline'` and source lists (`*`, `https:`...) next to `'strict-dynamic'` in `script-src`,
   - `'unsafe-inline'` and `'unsafe-eval'` in `default-src` when no directive inherits them.
5. Check the remaining values. A value is critical when it lets injected code run:
   `'unsafe-inline'` or `'unsafe-eval'` in the directive governing scripts, or `*`, `http:`,
   `https:` or `data:` in the directive governing scripts or plugins. Elsewhere, such as
   `img-src *` or `style-src 'unsafe-inline'`, an unsafe value costs points but is not critical.
6. Score the policy strength from 0 to 100: 10 points for each of the eight recommended
   directives it sets, 10 when the sources governing scripts are `'none'` or only nonces and
   hashes, 10 when the sources governing plugins are `'none'`, and minus 15 for each unsafe value.
7. Map the score to a protection level: `excellent` from 80, `good` from 60, `acceptable`
   from 40, `weak` from 20 and `poor` below. A critical value makes the policy `unsafe`
   whatever its coverage, and its strength is capped at 19, below the `weak` band.

When the page enforces several policies, a resource loads only if every one of them allows it,
so the page is at least as protected as its strictest policy, and that one is graded.

Missing directives, recommendations and findings are listed in sorted order, so the same
policy always produces the same report.

`frame-ancestors` is checked here as well as in the `xframe` test, because it belongs to
both stories: it is part of the policy's completeness and it is the clickjacking defence.

## What it reports

The graded policy: where it came from (`source`: `header` or `meta`), how many policies the
page enforces (`policyCount`), the directives it declares, the unsafe values found in each
(`unsafeDirectives`), the values browsers ignore (`ignoredValues`), the critical ones
(`criticalVulns`), the recommended directives it is missing, a policy strength score and the
protection level that score maps to (`excellent`, `good`, `acceptable`, `weak`, `poor`), or
`unsafe` when a value lets injected script run.

## How the verdict is reached

| Level | When |
|---|---|
| **None** | Strength 80-100 (`excellent`): comprehensive policy, strict directives, no unsafe values |
| **Info** | Strength 60-79 (`good`): well configured, minor improvements possible |
| **Low** | Strength 0-59 (`acceptable`, `weak` or `poor`): present but protecting little |
| **Medium** | No enforced policy at all, or an unsafe one: `'unsafe-inline'` or `'unsafe-eval'` reaching scripts (directly or through `default-src`), or `*`, `http:`, `https:` or `data:` reaching scripts or plugins |

Calibrated to OWASP ZAP alerts 10038 (CSP header not set, Medium) and 10055 (CSP); see the
SiteTests overview for the severity scale. Certainty is always 100%: the policy is read the
way the browser reads it.

## Files

| File | Holds |
|---|---|
| `config.go` | What tunes it: identity constants, thresholds and confidence levels. |
| `core.go` | The test itself: `New()`, the `CSPAnalysis` it reports as metadata, and the analyze, evaluate and describe stages. |
| `policies.go` | Collects the policies the page enforces, from headers and `<meta>` elements. |
| `data.go` | The directive vocabulary: the scheme sources that admit any host, which directives a complete policy sets and what each of them is for, and which directives a `<meta>` policy cannot set. |
| `core_test.go` | Unit tests for grading and descriptions across valid, weak, invalid and missing values. |
| `UnitTests/` | Response fixtures (`.http`) and the tests that grade them. |

---

The shared framework and test conventions are described in the [SiteTests overview](../README.md).
