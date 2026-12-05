# Cross-Origin Security Headers Analysis

Reads the three headers that decide how far the page is isolated from other origins sharing the browser process. They are what closes the door on Spectre-style side-channel reads and on other sites embedding the page's resources — and they are also the precondition for a site to use the browser's high-resolution timers at all.

|  |  |
|---|---|
| **Test ID** | `cross-origin-x` |
| **Phase** | Response — reads the fetched page; it is the only phase skipped when the main request fails |
| **Category** | Headers |

```bash
go run ./App/main.go test --target example.com --tests cross-origin-x
```

## What it checks

- `Cross-Origin-Embedder-Policy` — whether the page requires everything it loads to opt in.
- `Cross-Origin-Resource-Policy` — who is allowed to load this response.
- `Cross-Origin-Opener-Policy` — whether the page keeps its own browsing context group.
- Values that are present but permissive, which configure the header without gaining the protection.

## How it works

1. Read all three headers and take the policy each declares, lowercased and without
   parameters — `require-corp; report-to="default"` declares `require-corp`.
2. Judge each on its own: whether it is present, and whether its value is one of the strict
   ones (`require-corp`, `same-origin`) or one of the permissive ones (`unsafe-none`,
   `cross-origin`).
3. Count how many are configured strictly, and report whether the combination amounts to
   cross-origin isolation — which needs COEP `require-corp` or `credentialless` together with
   COOP `same-origin`, not either alone. `same-origin-allow-popups` keeps popups in the
   page's browsing context group and `noopener-allow-popups` only severs the page from its
   opener, so neither isolates, though both count as strict.
4. Excellent needs all three headers strict and isolation effective. Good needs either
   isolation — whatever CORP says, since CORP governs who may load this response and matters
   for subresources far more than for the page — or all three headers strict. Otherwise the level follows how many
   headers are strict — headers present with permissive values count for nothing.

## What it reports

| Key | Meaning |
|---|---|
| `hasCOEP` / `hasCORP` / `hasCOOP` | Whether each header is present |
| `coepValue` / `corpValue` / `coopValue` | The declared policies, lowercased and without parameters such as `report-to` |
| `configuredHeaders` | Which of the three are set |
| `missingHeaders` | Which are absent |
| `isolationEffective` | Whether the combination achieves cross-origin isolation |
| `protectionLevel` | `Excellent`, `Good`, `Moderate`, `Basic` or `None` |
| `securityIssues` | What is wrong, in the operator's terms |
| `recommendedActions` | What to set instead |

## How the verdict is reached

| Level | When |
|---|---|
| **None** | All three headers strict and the page cross-origin isolated |
| **Info** | Isolated with CORP missing or permissive (e.g. CORP `cross-origin`), or all three strict without isolation (e.g. COOP `same-origin-allow-popups`) |
| **Low** | Anything less — two, one or no headers strict, whether absent or present with permissive values such as `unsafe-none` |

Calibrated to OWASP ZAP alert 90004 (Insufficient Site Isolation Against Spectre Vulnerability, Low); see the SiteTests overview for the severity scale.

## Files

| File | Holds |
|---|---|
| `config.go` | What tunes it: identity constants, thresholds and confidence levels. |
| `core.go` | The test itself: `New()`, the `CrossOriginAnalysis` it reports as metadata, the analysis and the assembled verdict. |
| `core_test.go` | Unit tests for grading, protection levels and the description. |

---

The shared framework and test conventions are described in the [SiteTests overview](../README.md).
