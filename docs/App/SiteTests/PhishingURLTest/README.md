# Phishing URL Analysis

Analyses the URL itself, along two independent dimensions: who the hostname pretends to be, and what the rest of the URL carries. Both are needed, because a phishing link can use a perfect lookalike domain with harmless parameters, or a throwaway domain with a fully assembled credential-harvesting query string.

|  |  |
|---|---|
| **Test ID** | `phishing-url` |
| **Phase** | PreResponse — runs from the target URL alone, in parallel with the page fetch, so it still reports when the target is unreachable or blocked |
| **Category** | Phishing |

```bash
go run ./App/main.go test --target example.com --tests phishing-url
```

## What it checks

- **Hostname impersonation** — single-character typos, adjacent-character transpositions, letter substitutions attackers favour (`rn` for `m`, `1` for `l`), and homograph attacks using Unicode characters that render like ASCII letters.
- **URL parameters** — credentials embedded in the URL, session and payment data in the query string, victim identity used to pre-fill a landing page, brand keywords claimed outside the hostname, open-redirect targets pointing off-site, base64-hidden URLs and addresses, dangerous schemes such as `javascript:` and `data:`, and structural anomalies like an IP literal host or an oversized query.

## How it works

The two dimensions run independently, one per file in `modules/`.

**Hostname** (`domainimpersonation.go`) compares the host against the brand dataset:
- a brand's own domain or its `www` host is known-legitimate, which ends the analysis in the
  target's favour; any other host under a brand's domain (`mail.google.com`, a bucket on
  `amazonaws.com`) is the brand's namespace, not an imitation, and is not compared further
- both the full hostname and the site it belongs to are compared, so `www.paypa1.com` is
  caught as `paypa1.com`; `xn--` labels are decoded from Punycode first, so a homograph
  written as `xn--pypal-4ve.com` is compared as `pаypal.com`
- single-character edit distance — one insertion, deletion or substitution — for brand names
  of at least 5 letters (`minTypoNameLength`): one edit to a shorter name gives an ordinary
  different name (`be.com` for `me.com`, `user.com` for `uber.com`)
- adjacent-character transposition (`goolge`) and the letter-replacement table (`rn` for `m`,
  `1` for `l`, `0` for `o`), for brand names of at least 4 letters (`minVariantNameLength`).
  A replacement that is a single substitution (`paypa1`) is reported once, as a replacement,
  not also as a typo
- homograph detection: characters are normalised through the confusable map and re-compared,
  so a Cyrillic `а` in `pаypal.com` is caught even though the two strings differ in every byte

Brands are compared in alphabetical order and the first lookalike match wins, so a hostname
that resembles domains of two brands is always attributed to the same brand.

**Parameters** (`urlparameters.go`) walks the query string, the userinfo and the path,
matching parameter names against four databases and their values against the dangerous
scheme list. A name matches an entry when, without separators, it is the entry
(`client_secret`), or when it ends in the entry as whole words (`user_password`,
`accessToken`, `x-api-key`); an entry inside a longer word does not (`passengers`, `author`).
Entries shorter than four letters (`url`, `pin`, `sid`) match only the whole name. A redirect
counts as external when its target belongs to another site: `www.example.com` to
`shop.example.com` stays inside one, `alice.github.io` to `bob.github.io` does not. Base64-looking values are decoded and re-examined, which is what catches a
redirect target or a victim's e-mail address hidden one encoding deep.

`core.go` then combines the two verdicts and assembles the metadata.

## What it reports

Two nested objects plus the fields needed for a quick verdict:

| Key | Meaning |
|---|---|
| `url` | The analysed URL with every parameter value, the userinfo and the fragment replaced or removed |
| `host` | The hostname analysed |
| `is_suspicious` | Whether either dimension found anything |
| `detected_patterns` | Every indicator from both dimensions |
| `domain_analysis` | `matched_brand`, `matched_legitimate_domain`, `is_known_legitimate`, `lookalike_examples`, `homograph_char_count` |
| `parameter_analysis` | `parameter_count`, `credential_parameters`, `sensitive_parameters`, `identity_parameters`, `external_redirect_parameters`, `dangerous_scheme_parameters`, `encoded_payload_parameters`, `brand_keywords_in_url`, `structural_indicators`, `embedded_credentials`, `credential_values_present` |

Parameter **names** appear; parameter **values** never do.

## How the verdict is reached

Grades the evidence that the target is malicious, not a weakness of the site, so independent indicators may raise the level together; see the SiteTests overview for the severity scale.

- Each dimension is judged on its own and the higher classification wins, so a finding in either is never diluted by a clean result in the other.
- When **both** dimensions reach Medium, the result is escalated by one level: a lookalike hostname that also harvests data describes a complete phishing page rather than an isolated anomaly.

## Files

| File | Holds |
|---|---|
| `config.go` | What tunes it: identity constants, thresholds and confidence levels. |
| `core.go` | The test itself: `New()`, the `PhishingAnalysis` it reports as metadata, and how the two dimensions combine. |
| `core_test.go` | Unit tests for grading, certainty and redaction across hostname and parameter findings. |
| `data.go` | The brand and domain datasets, the letter-replacement table, the confusable-character map and the parameter name databases. This is the part of the test that dates fastest and is meant to be edited often. |
| `modules/domainimpersonation.go` | The hostname dimension and its `DomainAnalysis`. Brands are compared in alphabetical order, so a hostname close to two brands is always reported against the same one. |
| `modules/domainimpersonation_test.go` | Unit tests for brand selection and known domains. |
| `modules/punycode.go` | Decodes `xn--` hostname labels (RFC 3492) for the homograph comparison. |
| `modules/urlparameters.go` | The parameter dimension and its `ParameterAnalysis`. |

## Notes

Parameter values are never copied into the result. Only parameter names and a redacted form of the URL are reported — every value replaced by `[REDACTED]`, the userinfo masked and the fragment, where the OAuth implicit flow puts tokens, dropped — so a scan report can never leak the credentials or the victim's address this test warns about.

The sensitive-parameter list leaves out `code`: the OAuth authorization code travels in the query by design (RFC 6749, section 4.1.2).

A brand name placed in the subdomain of an unrelated domain (`paypal.com.secure-login.example`) is not detected: only the path and query are searched for brand keywords.

---

The shared framework and test conventions are described in the [SiteTests overview](../README.md).
