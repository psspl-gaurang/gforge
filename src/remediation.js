// Offline explanations and curated remediation guidance for GForge findings
// (issue #132). Read-only and static: nothing here reads file content, calls a
// provider, or rewrites code, and no matched value ever reaches this module.
//
// A rotation link is chosen by RULE ID alone, from the fixed table below, and
// is re-checked against a host allowlist before it is printed. A path, a
// matched string or a custom-rule description can never become a link.

import { LAYER_LABELS, PROVIDER_RULES, layerOfRule, sanitizeForTerminal } from "./scanner.js";

// Vendor-controlled hosts only. A link whose host is not listed here is dropped.
const ALLOWED_LINK_HOSTS = new Set([
  "api.slack.com",
  "app.mailgun.com",
  "app.sendgrid.com",
  "app.terraform.io",
  "cloud.digitalocean.com",
  "console.anthropic.com",
  "console.cloud.google.com",
  "console.twilio.com",
  "dashboard.stripe.com",
  "dashboard.vonage.com",
  "developer.hashicorp.com",
  "developer.squareup.com",
  "docs.aws.amazon.com",
  "docs.npmjs.com",
  "entra.microsoft.com",
  "github.com",
  "gitlab.com",
  "id.atlassian.com",
  "learn.microsoft.com",
  "linear.app",
  "mailchimp.com",
  "one.newrelic.com",
  "platform.openai.com",
  "pypi.org",
  "sentry.io",
  "supabase.com"
]);

const SAFE_LINK_RE = /^https:\/\/[a-z0-9.-]+\/[A-Za-z0-9_./~-]*$/;

// Returns the URL when it is https, on the allowlist, and free of userinfo,
// ports, queries, fragments and any character a terminal or shell treats
// specially; otherwise null.
export function safeLink(url) {
  if (typeof url !== "string" || !SAFE_LINK_RE.test(url)) return null;
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:" || parsed.username || parsed.password || parsed.port) return null;
  if (!ALLOWED_LINK_HOSTS.has(parsed.hostname)) return null;
  return url;
}

// provider key -> display name, rotation/revocation page (optional), and the
// provider-specific step. Order of keys does not matter; output is sorted.
const PROVIDERS = {
  aws: ["AWS", "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html", "Create a new access key, switch workloads to it, then deactivate and delete the exposed key in IAM."],
  github: ["GitHub", "https://github.com/settings/tokens", "Delete the exposed token under Settings > Developer settings, then issue a new one with the least scope needed."],
  gitlab: ["GitLab", "https://gitlab.com/-/user_settings/personal_access_tokens", "Revoke the token under User settings > Access tokens and create a replacement."],
  slack: ["Slack", "https://api.slack.com/apps", "Open your app, regenerate or revoke the token (or remove the webhook) and issue a new one."],
  stripe: ["Stripe", "https://dashboard.stripe.com/apikeys", "Roll the key in the Dashboard (Developers > API keys) so the old one expires."],
  google: ["Google Cloud", "https://console.cloud.google.com/apis/credentials", "Delete or regenerate the credential in APIs & Services > Credentials, and restrict the replacement."],
  "azure-storage": ["Azure Storage", "https://learn.microsoft.com/azure/storage/common/storage-account-keys-manage", "Regenerate the exposed account key and update consumers; prefer Entra ID or SAS tokens."],
  "azure-entra": ["Microsoft Entra ID", "https://entra.microsoft.com/", "In App registrations > Certificates & secrets, add a new secret and delete the exposed one."],
  twilio: ["Twilio", "https://console.twilio.com/", "Rotate the auth token or delete the API key in the Console and create a new one."],
  vonage: ["Vonage", "https://dashboard.vonage.com/", "Regenerate the API secret in the dashboard and update consumers."],
  sendgrid: ["SendGrid", "https://app.sendgrid.com/settings/api_keys", "Delete the key under Settings > API Keys and create a new one."],
  mailgun: ["Mailgun", "https://app.mailgun.com/settings/api_security", "Regenerate or delete the key under API security."],
  mailchimp: ["Mailchimp", "https://mailchimp.com/help/about-api-keys/", "Disable the key in Account > Extras > API keys and create a new one."],
  npm: ["npm", "https://docs.npmjs.com/revoking-access-tokens", "Revoke the token and create a new granular token with the least access needed."],
  pypi: ["PyPI", "https://pypi.org/manage/account/", "Remove the token under Account settings > API tokens and create a project-scoped one."],
  openai: ["OpenAI", "https://platform.openai.com/api-keys", "Delete the key on the API keys page and create a new one."],
  anthropic: ["Anthropic", "https://console.anthropic.com/settings/keys", "Delete the key in Console settings and create a new one."],
  digitalocean: ["DigitalOcean", "https://cloud.digitalocean.com/account/api/tokens", "Delete the token under API > Tokens and generate a new one."],
  vault: ["HashiCorp Vault", "https://developer.hashicorp.com/vault/docs/commands/token/revoke", "Revoke the token (`vault token revoke`) and issue a short-lived replacement."],
  atlassian: ["Atlassian", "https://id.atlassian.com/manage-profile/security/api-tokens", "Revoke the token in your Atlassian account security settings and create a new one."],
  linear: ["Linear", "https://linear.app/settings/account/security", "Revoke the key under Settings > Security & access and create a new one."],
  supabase: ["Supabase", "https://supabase.com/dashboard/account/tokens", "Revoke the token and rotate the project's service key in the project settings."],
  newrelic: ["New Relic", "https://one.newrelic.com/api-keys", "Delete the key on the API keys page and create a new one."],
  sentry: ["Sentry", "https://sentry.io/settings/account/api/auth-tokens/", "Revoke the auth token in Sentry settings and create a new one."],
  terraform: ["Terraform Cloud", "https://app.terraform.io/app/settings/tokens", "Delete the token in User settings > Tokens and create a new one."],
  square: ["Square", "https://developer.squareup.com/apps", "Open your application, regenerate the access token and update consumers."],
  doppler: ["Doppler", null, "Revoke the token in the Doppler dashboard (project access) and create a new one."],
  shopify: ["Shopify", null, "Rotate or uninstall the app's access token in the Shopify admin."],
  databricks: ["Databricks", null, "Revoke the token in User settings > Developer > Access tokens and create a new one."],
  postman: ["Postman", null, "Delete the key in Postman account settings > API keys and create a new one."],
  grafana: ["Grafana", null, "Delete the service-account token or cloud access policy token in Grafana and create a new one."],
  flyio: ["Fly.io", null, "Revoke the token with `fly tokens` or the dashboard and create a new one."],
  telegram: ["Telegram", null, "Send /revoke to @BotFather to issue a new bot token."]
};

const RULE_PROVIDER = {
  "aws-access-key-id": "aws",
  "github-pat": "github",
  "github-fine-grained-pat": "github",
  "gitlab-pat": "gitlab",
  "slack-token": "slack",
  "slack-app-token": "slack",
  "slack-webhook": "slack",
  "stripe-secret-key": "stripe",
  "google-api-key": "google",
  "gcp-oauth-secret": "google",
  "gcp-service-account-key": "google",
  "azure-storage-key": "azure-storage",
  "azure-entra-client-secret": "azure-entra",
  "twilio-api-key": "twilio",
  "twilio-auth-token": "twilio",
  "vonage-api-secret": "vonage",
  "sendgrid-key": "sendgrid",
  "mailgun-key": "mailgun",
  "mailchimp-key": "mailchimp",
  "npm-token": "npm",
  "pypi-token": "pypi",
  "openai-key": "openai",
  "anthropic-key": "anthropic",
  "digitalocean-token": "digitalocean",
  "doppler-token": "doppler",
  "shopify-token": "shopify",
  "square-token": "square",
  "telegram-bot-token": "telegram",
  "vault-token": "vault",
  "atlassian-api-token": "atlassian",
  "databricks-token": "databricks",
  "postman-api-key": "postman",
  "grafana-token": "grafana",
  "linear-api-key": "linear",
  "supabase-service-key": "supabase",
  "newrelic-key": "newrelic",
  "sentry-auth-token": "sentry",
  "flyio-token": "flyio",
  "terraform-cloud-token": "terraform"
};

// Redacted, value-free rationale for rules that are not a provider pattern.
const RATIONALE = {
  "private-key": "A private-key block header is present. Private keys grant whatever the matching public key is trusted for.",
  jwt: "A three-part signed token (header.payload.signature) is present. It may grant access until it expires.",
  "basic-auth-url": "A URL carries a user name and password. Anything that can read the file can reuse them.",
  "generic-secret-assignment": "A credential-style name (password, token, key, ...) is assigned a literal value instead of a reference.",
  "high-entropy-string": "A long, random-looking string has no recognizable name. It is a guess, not a known credential format.",
  "hardcoded-dotenv-secret": "A value that also appears in a local .env file is written into tracked code.",
  "secret-file": "The file name is one that normally holds credentials or key material. Its contents were not judged.",
  "secret-file-env": "The file name is an environment file, which normally holds secrets. Its contents were not judged.",
  "twilio-auth-token": "A bare 32-character hex value appears in a file that mentions Twilio. It is a guess from context.",
  "gcp-service-account-key": "The file has the structure of a Google Cloud service-account key (a whole cloud identity).",
  "k8s-secret-data": "A value sits under `data:` in a Kubernetes `kind: Secret` document. Base64 is encoding, not protection."
};

// Per-layer meaning of "how sure is GForge". Four distinct ideas, kept apart:
// a potential match, a known local-secret match, offline structural validation
// and (not performed) live verification.
const CONFIDENCE = {
  provider: "Structural match: the text has a vendor-specific prefix and shape. Checked offline against the pattern only; it is not proof the credential is live.",
  custom: "Matches a rule your team wrote in ~/.gforge/rules.json. Confidence is whatever that pattern deserves.",
  generic: "Potential match: a heuristic on the name and the literal value. It can be wrong, for example on placeholders.",
  entropy: "Potential match, lowest confidence: randomness alone, with no name or format to confirm it.",
  "secret-file": "File-name match: this kind of file usually holds secrets, but its contents were not inspected.",
  dotenv: "Known local-secret match: the value equals a secret already in your own .env file. The highest-precision signal, and still not a live check.",
  context: "Structural match from surrounding context (document type or nearby keywords). Stronger than a guess, weaker than a vendor prefix."
};

export const CONFIDENCE_KINDS = [
  "Potential match: a heuristic flagged text that looks like a secret; it may be a placeholder or a false positive.",
  "Known local-secret match: the text equals a secret value found in your own .env files.",
  "Offline structural validation: the text fits a vendor's format (prefix, length, alphabet) with no network call.",
  "Live verification: asking the provider whether the credential works. GForge does not do this and never contacts a provider."
];

const MAX_ID_SHOWN = 60;

export function knownRuleIds() {
  const ids = new Set([
    ...PROVIDER_RULES.map((rule) => rule.id),
    ...Object.keys(RATIONALE),
    ...Object.keys(RULE_PROVIDER)
  ]);
  return [...ids].sort();
}

// Describes one rule id. Unknown ids (a custom-pack rule, a typo) get the
// generic fallback and never a link; the id is only echoed after sanitizing.
export function explainRule(ruleId) {
  const id = sanitizeForTerminal(ruleId).slice(0, MAX_ID_SHOWN);
  const known = knownRuleIds().includes(ruleId);
  const layer = known ? layerOfRule(ruleId) : "custom";
  const providerKey = known ? RULE_PROVIDER[ruleId] : undefined;
  const provider = providerKey ? PROVIDERS[providerKey] : undefined;
  const rationale = known
    ? RATIONALE[ruleId] ?? providerRationale(ruleId)
    : "Not a built-in rule. It is probably from your custom rule pack (~/.gforge/rules.json) or mistyped; no provider guidance is available.";
  return {
    ruleId: id,
    known,
    layer,
    layerLabel: LAYER_LABELS[layer],
    confidence: CONFIDENCE[layer],
    rationale,
    provider: provider ? { name: provider[0], link: provider[1] ? safeLink(provider[1]) : null, step: provider[2] } : null
  };
}

function providerRationale(ruleId) {
  const rule = PROVIDER_RULES.find((candidate) => candidate.id === ruleId);
  const what = rule ? rule.description : "credential";
  return `Text fits the format of this credential type: ${sanitizeForTerminal(what)}. The matched value is never shown.`;
}

const REMOVE_STEPS = [
  "Remove the value from the staged change and read it from an environment variable or secret manager instead.",
  "Commit only the reference (for example process.env.NAME), never the value.",
  "GForge does not rewrite your code; make the edit yourself."
];

const ROTATE_STEPS = [
  "Rotate if the value was ever committed, pushed, shared, logged or pasted anywhere; treat it as exposed.",
  "Create the replacement first, update what uses it, then revoke the old credential.",
  "Rewriting history removes a copy, not the exposure: rotation is still required."
];

const FALSE_POSITIVE_STEPS = [
  "Prefer the narrowest option: an inline `gforge:allow` comment on that one line.",
  "Otherwise add a specific path or pattern to .gforgeignore, and review it in code review.",
  "`git commit --no-verify` skips every check for the commit; it is not a fix."
];

// Builds the full text for `gforge explain`. `ruleIds` is deduplicated and
// sorted so the output is identical for the same set of ids in any order.
export function formatExplanation(ruleIds = []) {
  const ids = [...new Set(ruleIds.map(String))].sort();
  const lines = [];

  if (ids.length === 0) {
    lines.push("GForge explain - how to read and resolve a finding (offline, read-only)", "");
    lines.push("Rules:", "  " + wrapIds(knownRuleIds()), "", "Run `gforge explain <rule-id>` for one rule.", "");
  } else {
    lines.push("GForge explain (offline, read-only)", "");
    for (const id of ids) {
      const info = explainRule(id);
      lines.push(`[${info.ruleId}]${info.known ? "" : " (unknown rule)"}`);
      lines.push(`  Layer:      ${info.layerLabel}`);
      lines.push(`  Confidence: ${info.confidence}`);
      lines.push(`  Why:        ${info.rationale}`);
      if (info.provider) {
        lines.push(`  Provider:   ${info.provider.name}`);
        lines.push(`  Rotate:     ${info.provider.step}`);
        if (info.provider.link) lines.push(`  Link:       ${info.provider.link}`);
      }
      lines.push("");
    }
  }

  lines.push("What the confidence labels mean:");
  for (const kind of CONFIDENCE_KINDS) lines.push(`  - ${kind}`);
  lines.push("", "1. Remove it from the staged code (use a secret reference):");
  for (const step of REMOVE_STEPS) lines.push(`  - ${step}`);
  lines.push("", "2. Rotate or revoke an exposed credential (a separate step):");
  for (const step of ROTATE_STEPS) lines.push(`  - ${step}`);
  lines.push("", "3. If it is a false positive (narrowest first):");
  for (const step of FALSE_POSITIVE_STEPS) lines.push(`  - ${step}`);
  lines.push("", "Links are a fixed, curated list chosen by rule id; verify the address in your browser before signing in.");
  return `${lines.join("\n")}\n`;
}

function wrapIds(ids, width = 76) {
  const rows = [];
  let row = "";
  for (const id of ids) {
    if (row && row.length + id.length + 1 > width - 2) {
      rows.push(row);
      row = "";
    }
    row = row ? `${row} ${id}` : id;
  }
  if (row) rows.push(row);
  return rows.join("\n  ");
}
