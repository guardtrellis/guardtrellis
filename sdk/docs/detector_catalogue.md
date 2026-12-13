# Detector catalogue

Every finding code the SDK can emit, the decision-table class it belongs to
([decision table](../../docs/spec/decision-table.md)), and where it comes from. The
mapping is `guardtrellis.detectors.CLASS_BY_CODE`; `finding_class(code)` reads it and falls
back by prefix (`secret_` to `secret`, `pii_` to `pii`, anything else to `scan_error`).
A test fails if this page, the mapping and the codes the SDK emits ever disagree.

"Where" names the detector option that enables a code; "default" means the default
profile's `SecretScanner()` or `PIIScanner()`. The `legacy-0.2` profile emits only
`secret_github_classic`, `secret_github_fine_grained`, `secret_aws_access_key_id`,
`secret_private_key`, the opt-in URI and Stripe codes, `pii_email`, `pii_phone`, `pii_ssn`
and the error codes.

## secret

A credential in a high-confidence format. agent-default blocks it going out and redacts it coming back.

| Code | Class | Where | What it matches |
| --- | --- | --- | --- |
| `literal_match` | secret | `LiteralScanner` | A literal the caller chose to block |
| `secret_amqp_uri` | secret | `extended_uris`, default | AMQP URI with a password (default: when the password looks generated, glued or with a driver too) |
| `secret_anthropic_api_key` | secret | default | Anthropic API key (`sk-ant-api03-` and kin) |
| `secret_aws_access_key_id` | secret | default | AWS access key ID (`AKIA`, `ASIA`) |
| `secret_azure_storage_key` | secret | default | Azure storage account key (`AccountKey=`) |
| `secret_digitalocean_token` | secret | default | DigitalOcean token (`dop_v1_`, `doo_v1_`, `dor_v1_`) |
| `secret_encoded_anthropic_api_key` | secret | default | `secret_anthropic_api_key` found inside base64 (wrapped, nested once, UTF-16LE) |
| `secret_encoded_aws_access_key_id` | secret | default | `secret_aws_access_key_id` found inside base64 (wrapped, nested once, UTF-16LE) |
| `secret_encoded_azure_storage_key` | secret | default | `secret_azure_storage_key` found inside base64 (wrapped, nested once, UTF-16LE) |
| `secret_encoded_digitalocean_token` | secret | default | `secret_digitalocean_token` found inside base64 (wrapped, nested once, UTF-16LE) |
| `secret_encoded_github_classic` | secret | default | `secret_github_classic` found inside base64 (wrapped, nested once, UTF-16LE) |
| `secret_encoded_github_fine_grained` | secret | default | `secret_github_fine_grained` found inside base64 (wrapped, nested once, UTF-16LE) |
| `secret_encoded_gitlab_token` | secret | default | `secret_gitlab_token` found inside base64 (wrapped, nested once, UTF-16LE) |
| `secret_encoded_huggingface_token` | secret | default | `secret_huggingface_token` found inside base64 (wrapped, nested once, UTF-16LE) |
| `secret_encoded_npm_token` | secret | default | `secret_npm_token` found inside base64 (wrapped, nested once, UTF-16LE) |
| `secret_encoded_openai_api_key` | secret | default | `secret_openai_api_key` found inside base64 (wrapped, nested once, UTF-16LE) |
| `secret_encoded_private_key` | secret | default | `secret_private_key` found inside base64 (wrapped, nested once, UTF-16LE) |
| `secret_encoded_pypi_token` | secret | default | `secret_pypi_token` found inside base64 (wrapped, nested once, UTF-16LE) |
| `secret_encoded_sendgrid_api_key` | secret | default | `secret_sendgrid_api_key` found inside base64 (wrapped, nested once, UTF-16LE) |
| `secret_encoded_shopify_token` | secret | default | `secret_shopify_token` found inside base64 (wrapped, nested once, UTF-16LE) |
| `secret_encoded_slack_token` | secret | default | `secret_slack_token` found inside base64 (wrapped, nested once, UTF-16LE) |
| `secret_encoded_slack_webhook` | secret | default | `secret_slack_webhook` found inside base64 (wrapped, nested once, UTF-16LE) |
| `secret_encoded_telegram_bot_token` | secret | default | `secret_telegram_bot_token` found inside base64 (wrapped, nested once, UTF-16LE) |
| `secret_encoded_twilio_api_key` | secret | default | `secret_twilio_api_key` found inside base64 (wrapped, nested once, UTF-16LE) |
| `secret_github_classic` | secret | default | GitHub classic token (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`) |
| `secret_github_fine_grained` | secret | default | GitHub fine-grained token (`github_pat_`) |
| `secret_gitlab_token` | secret | default | GitLab token (`glpat-`, `gldt-`, `glptt-`) |
| `secret_huggingface_token` | secret | default | Hugging Face token (`hf_`) |
| `secret_mongodb_uri` | secret | `connection_strings`, default | MongoDB URI with a password (default: when the password looks generated, glued or with a driver too) |
| `secret_mysql_uri` | secret | `extended_uris`, default | MySQL or MariaDB URI with a password (default: when the password looks generated, glued or with a driver too) |
| `secret_npm_token` | secret | default | npm token (`npm_`) |
| `secret_openai_api_key` | secret | default | OpenAI API key (`sk-proj-`, `sk-svcacct-`, `sk-admin-`, legacy `T3BlbkFJ`) |
| `secret_postgresql_uri` | secret | `connection_strings`, default | PostgreSQL URI with a password (default: when the password looks generated, glued or with a driver too) |
| `secret_private_key` | secret | default | PEM private-key envelope (RSA, EC, DSA, OpenSSH, encrypted, PKCS #8) |
| `secret_pypi_token` | secret | default | PyPI API token (`pypi-AgEIcHlwaS5vcmc`) |
| `secret_redis_uri` | secret | `extended_uris`, default | Redis URI with a password (default: when the password looks generated, glued or with a driver too) |
| `secret_sendgrid_api_key` | secret | default | SendGrid API key (`SG.`) |
| `secret_shopify_token` | secret | default | Shopify token (`shpat_`, `shpss_`, `shpca_`, `shppa_`) |
| `secret_slack_token` | secret | default | Slack token (`xoxb-`, `xoxp-`, `xapp-` and kin) |
| `secret_slack_webhook` | secret | default | Slack incoming-webhook URL |
| `secret_stripe_restricted_live` | secret | `stripe_keys`, default | Stripe restricted key, live mode (default: `rk_live_` and 24 or more letters and digits) |
| `secret_stripe_restricted_test` | secret | `stripe_keys` | Stripe restricted key, test mode |
| `secret_stripe_secret_live` | secret | `stripe_keys`, default | Stripe secret key, live mode (default: `sk_live_` and 24 or more letters and digits) |
| `secret_stripe_secret_test` | secret | `stripe_keys` | Stripe secret key, test mode |
| `secret_telegram_bot_token` | secret | default | Telegram bot token (`<id>:AA...`) |
| `secret_twilio_api_key` | secret | default | Twilio API key SID (`SK` + 32 hex) with the word Twilio within 80 characters |

## secret_weak

A credential shape with weaker evidence. Only `SecretScanner` treats these as warnings: it reports them with `weak_action` (WARN by default) when nothing stronger is found. In hooks and `engine.decide` they follow the decision table's `secret_weak` rows, the same under agent-default, `secrets` and `privacy`: a warning on `prompt`, `tool_args` and `file_read_content` (so an AWS secret key in a command is warned on, not blocked), and redacted in `tool_output` and `tool_error`. Under `audit` they warn everywhere. This holds for the four codes on by default since the detection boost too: `secret_aws_secret_access_key`, `secret_datadog_api_key`, `secret_credential_assignment` and `secret_bearer_token`.

| Code | Class | Where | What it matches |
| --- | --- | --- | --- |
| `secret_aws_secret_access_key` | secret_weak | default | 40-character value assigned to `aws_secret_access_key`, or to the `SecretAccessKey` field of AWS CLI and SDK JSON |
| `secret_bearer_token` | secret_weak | `credential_assignments`, default | Literal value after `Bearer` (default: after `Authorization: Bearer`, 32 or more characters in both cases and digits, not a JWT) |
| `secret_credential_assignment` | secret_weak | `credential_assignments`, default | (Default: a value of 16 to 256 characters in both cases and digits assigned to an environment-style name such as `DB_PASSWORD` or `API_TOKEN`; a whole value that is a placeholder (`<...>`, `${...}`) or words and digits (`YourApiTokenHere123`, `ChangeMe1234567890`, `MyServiceAccountToken2`) is skipped; a generated value next to a placeholder word is not.) Literal value assigned to `password`, `secret`, `api_key`, `access_token` and kin (code, code references, placeholders, word phrases with a placeholder or credential word such as `test-api-key`, a placeholder word with a weak remainder such as `password123`, and low-entropy values skipped; a passphrase such as `correct-horse-battery-staple` is reported) |
| `secret_datadog_api_key` | secret_weak | default | 32-hex value assigned to `DD_API_KEY` |
| `secret_encoded_google_api_key` | secret_weak | default | `secret_google_api_key` found inside base64 (wrapped, nested once, UTF-16LE) |
| `secret_encoded_jwt` | secret_weak | default | `secret_jwt` found inside base64 (wrapped, nested once, UTF-16LE) |
| `secret_google_api_key` | secret_weak | default | Google API key (`AIza`); public by design in many apps |
| `secret_jwt` | secret_weak | default | JSON Web Token (`eyJ...eyJ...sig`); common in test fixtures |

## pii

Personal data. agent-default warns on prompts only; privacy blocks going out and redacts coming back.

| Code | Class | Where | What it matches |
| --- | --- | --- | --- |
| `pii_aadhaar` | pii | `formats`, default | Aadhaar number (Verhoeff check digit; default: with `Aadhaar`, `UIDAI` or `UID` nearby) |
| `pii_card` | pii | default | Payment card (issuer prefix and Luhn; a bare digit run needs a payment word nearby) |
| `pii_email` | pii | default | E-mail address |
| `pii_iban` | pii | default | IBAN (country length and ISO 13616 mod-97) |
| `pii_in_mobile` | pii | `formats`, default | Indian mobile number (default: with a word that names a phone nearby: `mobile`, `mob`, `phone`, `cell` (not before a spreadsheet reference such as `A1`), `WhatsApp`, `SMS`, `contact number`, `call me`, `my number`, `+91` or `0091`; not `number`, `call` or `contact` alone) |
| `pii_pan` | pii | `formats`, default | Indian PAN (default: with `PAN` or `permanent account number` nearby) |
| `pii_phone` | pii | default | International `+` phone number (contiguous, or grouped with `phone_mode="formatted"`) |
| `pii_ssn` | pii | default | US Social Security number shape |

## invisible

Characters that can hide instructions.

| Code | Class | Where | What it matches |
| --- | --- | --- | --- |
| `invisible_control` | invisible | `InvisibleScanner` | Unicode control or format character other than tab, CR and LF |

## sensitive_path

No SDK detector emits this class yet; path rules arrive with the hook CLI.

## coverage_partial

A pass could not finish; something may have been missed. Every policy warns. `SecretScanner` adds it without a span.

| Code | Class | Where | What it matches |
| --- | --- | --- | --- |
| `coverage_partial_encoded` | coverage_partial | default | The base64 pass ran out of budget; later encoded runs were not checked |
| `coverage_partial_json` | coverage_partial | default | The JSON string pass ran out of budget; later string values were not checked |

## over_cap

More findings than the reporting cap.

| Code | Class | Where | What it matches |
| --- | --- | --- | --- |
| `finding_limit_exceeded` | over_cap | any scanner | More than 256 findings in one scanner result (0.2.1 mode: the result is an error) |
| `over_cap` | over_cap | engine, protocol v1 | Marker after the first 256 findings when capped findings are on; the engine always uses it, and has the detector list every finding again so a redaction masks each one |

## scan_error

The SDK could not scan or the input was refused. Every blocking policy fails closed.

| Code | Class | Where | What it matches |
| --- | --- | --- | --- |
| `callback_error` | scan_error | `Guard.run` | The model callback raised |
| `callback_timeout` | scan_error | `Guard.arun` | The model callback exceeded its time budget |
| `connection_string_configuration_error` | scan_error | `connection_strings` | Connection-string detection configured without BLOCK |
| `connection_string_limit_exceeded` | scan_error | `connection_strings` | Input over 100,000 characters or over 256 candidates |
| `deadline_exceeded` | scan_error | hook CLI | The hook's internal deadline (20 s) passed before a decision: blocking policies fail closed, `audit` warns |
| `event_bad_shape` | scan_error | hook CLI | A hook event that is JSON but not the host's event: not an object, a field missing or of the wrong type, or an event name the payload and `--event` disagree on |
| `event_invalid_json` | scan_error | hook CLI | A hook event that is not valid UTF-8 JSON (`NaN` and `Infinity` included) |
| `event_too_deep` | scan_error | hook CLI | A hook event nested more than 200 levels deep (objects and arrays, the event itself counting as one; `hooks._json.MAX_DEPTH`) |
| `event_too_large` | scan_error | hook CLI | A hook event over 16 MiB, which is not read |
| `event_unknown` | scan_error | hook CLI | A hook event this host's hooks do not handle |
| `internal_error` | scan_error | hook CLI | The hook raised an unexpected error before a decision: blocking policies fail closed, `audit` warns |
| `invalid_text_type` | scan_error | `Guard` | Input was not a string |
| `json_duplicate_key` | scan_error | `JSONScanner` | A key repeated in one object |
| `json_invalid` | scan_error | `JSONScanner` | Not valid JSON |
| `json_non_finite` | scan_error | `JSONScanner` | NaN or Infinity |
| `json_object_required` | scan_error | `JSONScanner` | Top level is not an object |
| `json_schema_mismatch` | scan_error | `JSONScanner` | Fails the configured schema |
| `json_schema_work_limit` | scan_error | `JSONScanner` | Schema validation exceeded its work budget |
| `json_too_deep` | scan_error | `JSONScanner` | Nesting beyond `max_depth` |
| `mask_limit_exceeded` | scan_error | engine | Past the finding cap, one window of a custom scanner that sets `lists_every_finding` held more than 16,384 separate findings to mask (`guard.MAX_MASKED_FINDINGS`); it fails closed. Invisible characters never reach it: they are removed however dense |
| `scanner_error` | scan_error | any scanner | A scanner raised or returned an invalid result |
| `scanner_timeout` | scan_error | `Guard` (async) | A scanner exceeded its time budget |
| `scan_budget_exceeded` | scan_error | engine | Text past the 1,000,000-character scan budget was not read; it fails closed |
| `stripe_key_limit_exceeded` | scan_error | `stripe_keys` | Input over 100,000 characters or over 256 candidates |
| `text_limit_exceeded` | scan_error | `Guard` | Input over the guard's `max_chars` |
| `tool_not_allowed` | scan_error | `ToolGuard` | A tool name outside the allowed set |
