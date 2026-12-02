# GForge Detector Inventory

Single source for what each detector matches, where its format comes from, what
it misses, and who reviews it. `test/detectors.test.js` fails if a rule in
`src/scanner.js` has no row here, a row has no rule, or the measured table below
is stale.

## Maintenance Process

- **Prioritize** by user demand and #116 benchmark failures. Neither data source
  is in this repository yet, so the first batch (#133) was chosen on shape
  stability only: the credential has a documented literal prefix or a documented
  variable name. Re-rank when #116 data exists.
- **Contextual formats.** A bare hex or base64 run is never matched on shape.
  It needs a literal prefix (Hugging Face) or a paired field name (Datadog).
  Providers with neither stay with the generic and entropy layers. Not added:
  Cloudflare API tokens, Algolia keys, Discord bot tokens, bare Datadog hex.
- **Every added or changed detector** needs, in `test/detectors.test.js`: safe
  synthetic positives (including legacy and current variants), near misses,
  placeholders, ordinary-code negatives, evasion wrappers, and a bounded-time
  case. Fixtures are built at runtime, never written as literal tokens.
- **Known misses are pinned.** Concatenated or base64-wrapped tokens are not
  detected per line; decoding is #119. Org-wide policy is #122.
- **Provenance.** Original rules were ported from the gitleaks ruleset (MIT).
  The #133 rules were written from documented prefixes and lengths; no rule text
  was copied. If logic is borrowed later, record the source and licence here and
  keep the Apache-2.0 `LICENSE` and `NOTICE` intact.
- **Release.** Detector changes ship in normal reviewed releases and are listed
  under Coverage Changes. Rules are never fetched or executed at commit time.
- **References.** The Reference column names where to check the format. It was
  not re-fetched when this inventory was written, so the reviewer confirms it
  against the vendor page at release time.
- **Owner** is the person who approves format changes.

## Inventory

Fixtures: `full` = complete #133 matrix; `bench` = one positive in the benchmark;
other entries name the extra test group in `test/scanner.test.js`.

| Rule | Variants | Reference | Limitations | Fixtures | Owner |
|---|---|---|---|---|---|
| `private-key` | PEM `BEGIN ... PRIVATE KEY`, incl. RSA/EC/OPENSSH/PGP block | RFC 7468 | Header only; body not validated | bench, scanner.test.js | @psspl-gaurang |
| `aws-access-key-id` | `AKIA`, `ASIA`, `AGPA`, `AIDA`, `AROA`, `AIPA`, `ANPA`, `ANVA`, `A3T` + 16 | AWS IAM identifiers | ID only; secret key left to generic layer | bench, scanner.test.js | @psspl-gaurang |
| `github-pat` | `ghp_` `gho_` `ghu_` `ghs_` `ghr_` + 36 or more | GitHub token formats | Pre-2021 40-hex tokens not matched | bench, scanner.test.js | @psspl-gaurang |
| `github-fine-grained-pat` | `github_pat_` + 22 or more | GitHub token formats | None known | bench | @psspl-gaurang |
| `gitlab-pat` | `glpat-` + 20 or more | GitLab token overview | Other `gl*` prefixes not covered | bench | @psspl-gaurang |
| `slack-token` | `xoxb-` `xoxa-` `xoxp-` `xoxr-` `xoxs-` | Slack token types | Other `xox` types not covered | bench | @psspl-gaurang |
| `slack-app-token` | `xapp-N-` | Slack token types | None known | bench | @psspl-gaurang |
| `slack-webhook` | `hooks.slack.com/services/T/B/secret` | Slack incoming webhooks | URL form only | bench | @psspl-gaurang |
| `stripe-secret-key` | `sk_` `rk_` + `live` or `test` | Stripe API keys | Webhook secrets (`whsec_`) not covered | bench, scanner.test.js | @psspl-gaurang |
| `google-api-key` | `AIza` + 35 | Google API keys | Key is often public by design (browser keys) | bench, scanner.test.js | @psspl-gaurang |
| `gcp-oauth-secret` | `GOCSPX-` + 20 or more | Google OAuth clients | None known | bench | @psspl-gaurang |
| `azure-storage-key` | `AccountKey=` + 86 base64 + `==` | Azure storage connection strings | SAS tokens not covered | bench, #28 tests | @psspl-gaurang |
| `azure-entra-client-secret` | 40 chars with `~` near the start | Entra app registrations | Shape only, so rare 40-char tilde strings can match | bench, #28 tests | @psspl-gaurang |
| `twilio-api-key` | `SK` or `AC` + 32 hex | Twilio API keys | `AC` is an account SID, an identifier rather than a secret | bench | @psspl-gaurang |
| `vonage-api-secret` | `api_secret=` + 16, or `new Vonage(key, secret)` | Vonage SDKs | Bare secret has no prefix, so context only | bench, #28 tests | @psspl-gaurang |
| `sendgrid-key` | `SG.` + 22 + `.` + 43 | SendGrid API keys | None known | bench | @psspl-gaurang |
| `mailgun-key` | `key-` + 32 alphanumeric | Mailgun API keys | Loose legacy prefix; new keys are not this shape | bench | @psspl-gaurang |
| `mailchimp-key` | 32 hex + `-us` + 1 or 2 digits | Mailchimp API keys | Datacentres outside `us` not covered | bench | @psspl-gaurang |
| `npm-token` | `npm_` + 36 | npm access tokens | Legacy UUID tokens not covered | bench, scanner.test.js | @psspl-gaurang |
| `pypi-token` | `pypi-AgEIcHlwaS` + 50 or more | PyPI API tokens | None known | bench | @psspl-gaurang |
| `openai-key` | `sk-` or `sk-proj-` + 20 or more | OpenAI API keys | Matches any `sk-` run, so it overlaps `anthropic-key` | bench | @psspl-gaurang |
| `anthropic-key` | `sk-ant-` + 20 or more | Anthropic API keys | None known | bench | @psspl-gaurang |
| `digitalocean-token` | `doo_v1_` `dop_v1_` `dor_v1_` `dot_v1_` + 64 hex | DigitalOcean tokens | None known | bench | @psspl-gaurang |
| `doppler-token` | `dp.pt.` `dp.st.` `dp.ct.` `dp.sa.` + 40 or more | Doppler tokens | None known | bench | @psspl-gaurang |
| `shopify-token` | `shpat_` `shpca_` `shppa_` `shpss_` + 32 hex | Shopify access tokens | None known | bench | @psspl-gaurang |
| `square-token` | `sq0atp-` + 22, or `EAAA` + 60 | Square OAuth | None known | bench | @psspl-gaurang |
| `telegram-bot-token` | 8-10 digits + `:AA` + 33 | Telegram Bot API | None known | bench | @psspl-gaurang |
| `vault-token` | `hvs.` `hvb.` `hvr.` + 24 or more | HashiCorp Vault tokens | Legacy `s.` tokens not covered | bench, #95 tests | @psspl-gaurang |
| `atlassian-api-token` | `ATATT3` + 20 or more | Atlassian API tokens | None known | bench, #95 tests | @psspl-gaurang |
| `databricks-token` | `dapi` + 32 hex, optional `-N` | Databricks PATs | None known | bench, #95 tests | @psspl-gaurang |
| `postman-api-key` | `PMAK-` + 24 hex + `-` + 34 hex | Postman API keys | None known | bench, #95 tests | @psspl-gaurang |
| `grafana-token` | `glsa_` + 32 + `_` + 8 hex, or `glc_` + 32 or more | Grafana service accounts | None known | bench, #95 tests | @psspl-gaurang |
| `linear-api-key` | `lin_api_` + 40 | Linear API keys | None known | bench, #95 tests | @psspl-gaurang |
| `supabase-service-key` | `sbp_` + 40 hex | Supabase access tokens | JWT-style service keys fall to `jwt` | bench, #95 tests | @psspl-gaurang |
| `newrelic-key` | `NRAK-` + 27 | New Relic API keys | None known | bench, #95 tests | @psspl-gaurang |
| `sentry-auth-token` | `sntrys_` `sntryu_` + 32 or more | Sentry auth tokens | Legacy 64-hex tokens not covered | bench, #95 tests | @psspl-gaurang |
| `flyio-token` | `fm1` `fm2` + optional letter + `_` + 40 or more | Fly.io tokens | None known | bench, #95 tests | @psspl-gaurang |
| `terraform-cloud-token` | 14 + `.atlasv1.` + 60 or more | Terraform Cloud tokens | None known | bench, #95 tests | @psspl-gaurang |
| `huggingface-token` | current `hf_` + 34 letters; legacy org `api_org_` + 34 letters | Hugging Face user access tokens | Letters only, so a token with digits is missed; repeated-character placeholders skipped | full | @psspl-gaurang |
| `groq-api-key` | `gsk_` + 52 alphanumeric | Groq console API keys | Repeated-character placeholders skipped | full | @psspl-gaurang |
| `perplexity-api-key` | `pplx-` + 48 alphanumeric | Perplexity API settings | Repeated-character placeholders skipped | full | @psspl-gaurang |
| `datadog-key` | paired field: `DD_API_KEY` `DATADOG_API_KEY` + 32 hex; `DD_APP_KEY` `DD_APPLICATION_KEY` + 40 hex | Datadog API and application keys | Needs the variable name; `datadog.yaml` `api_key:` and unnamed hex are not matched | full | @psspl-gaurang |
| `jwt` | `eyJ.eyJ.sig` three-part token | RFC 7519 | Signed tokens are often short-lived or public | bench | @psspl-gaurang |
| `basic-auth-url` | `scheme://user:pass@host` | RFC 3986 | Skips passwords under 3 characters | bench, scanner.test.js | @psspl-gaurang |
| `twilio-auth-token` | 32 hex in a file that also has a Twilio SID or the word twilio | Twilio auth tokens | Context rule; any 32-hex value in such a file | scanner.test.js | @psspl-gaurang |
| `gcp-service-account-key` | JSON key file with `private_key_id` | Google service account keys | Context rule; document-level fields | #95 tests | @psspl-gaurang |
| `k8s-secret-data` | `data:` values in a `kind: Secret` document | Kubernetes Secrets | Context rule; SealedSecret and templates skipped | #95 tests | @psspl-gaurang |

## Measured Coverage

Reproduce with `GFORGE_BENCHMARK=1 node --test test/detectors.test.js`.

- `dev` fixtures are what the rules were written against. `heldout` fixtures use
  different alphabets and wording and were never used to tune a regex. The same
  author wrote both, so treat heldout as a regression guard, not an independent audit.
- Recall counts positives and evasion wrappers; known misses are excluded.
  Negatives are near misses, placeholders and ordinary code.
- The any-layer view includes the generic and entropy layers, which flag a
  truncated `KEY=value` line on their own. Provider columns isolate the detectors.
- Detector count is not the metric. #116 benchmark failures are not yet
  available, so this corpus is the only measured set; replace it when #116 lands.

| Set | Rules | Positives | Recall, any layer | Recall, provider rules | Recall, expected rule | Negatives | False positives, any layer | False positives, provider rules | Provider precision |
|---|---|---|---|---|---|---|---|---|---|
| dev | before #133 | 70 | 90.0% | 57.1% | 57.1% | 31 | 19 | 0 | 100.0% |
| dev | after #133 | 70 | 100.0% | 100.0% | 100.0% | 31 | 19 | 0 | 100.0% |
| heldout | before #133 | 70 | 90.0% | 57.1% | 57.1% | 31 | 19 | 0 | 100.0% |
| heldout | after #133 | 70 | 100.0% | 100.0% | 100.0% | 31 | 19 | 0 | 100.0% |

## Coverage Changes

- **#133**: added `huggingface-token` (current and legacy org prefixes),
  `groq-api-key`, `perplexity-api-key`, and paired-field `datadog-key`. Provider
  recall on the benchmark rose from 57.1% to 100.0% on both sets with no
  provider-layer false positives. The established rules gained benchmark
  fixtures.
