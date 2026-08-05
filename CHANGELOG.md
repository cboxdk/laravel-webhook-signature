# Changelog

All notable changes to this package are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-08-05

First release. The API is settled but the version stays in 0.x while it is proven
against real traffic — note that Composer's caret excludes 0.2 from `^0.1`, so a minor
bump requires consumers to widen their constraint.

### Security

- `Secret` now redacts through `json_encode()` and refuses `serialize()` outright. It
  previously redacted only string casts and dumps, so a secret reached any JSON log
  formatter or queue payload verbatim. `var_export()` remains uncoverable and is documented
  as such.

### Added

- `CONTRIBUTING.md` and an issue-template config routing vulnerability reports to private
  disclosure rather than a public issue.

- Verification-only webhook signature checking, with no migrations, models or queued jobs.
- Nine bundled schemes: `github`, `stripe`, `slack`, `shopify`, `standard-webhooks`,
  `twilio`, `mailgun`, `postal`, `cbox`. `postal` is asymmetric — an RSA signature verified
  against a public key — with the SHA-256 header taking precedence outright so a failed
  check cannot be downgraded to the legacy SHA-1 header.
- A generic HMAC driver, so a provider that is not bundled can be described in
  configuration — validated strictly, never silently defaulted.
- Secret rotation: an endpoint holds a set of live secrets, all evaluated without an early
  exit, and `VerifiedWebhook::$secretId` reports which one verified.
- Replay protection: timestamp binding where the provider supports it, plus optional
  single-use enforcement via a `ReplayGuard` (off by default — it needs a shared store to
  be correct).
- Route middleware `webhook.signature:{endpoint}`, answering 401 for a caller's mistake and
  500 for our own missing configuration, so a provider retries rather than discarding.
- Outbound signing at send time via `Http::webhookSignature('endpoint')`, applied by Guzzle
  middleware so the signed bytes are the sent bytes.
- `InteractsWithWebhookSignatures` test trait, an `ArrayReplayGuard` and a `FrozenClock`.
- `php artisan webhook:sign` for exercising a local endpoint with a real signature.
- `WebhookVerified` and `WebhookRefused` events, carrying the typed failure reason so a
  host can page on a configuration fault and merely count a forgery.
- Architecture tests enforcing the properties the security documentation claims.
- `php artisan webhook:verify` — takes a delivery you actually received and explains the
  outcome, distinguishing a stale capture from a forged one by re-checking with the window
  disabled.
- `VerifiedWebhook::fromRequestOrFail()`, so a controller cannot proceed on an unverified
  request by forgetting a null check.
- Conformance tests for every bundled scheme against a signature produced by an
  implementation other than this one: the worked examples GitHub, Slack, Standard Webhooks
  and Twilio publish, RFC 4231 vectors for the HMAC primitive, and captured signatures from
  `stripe/stripe-php`, `shopify/shopify-api`, `mailgun/mailgun-php`, the Standard Webhooks
  reference library, the openssl CLI, and the signer already deployed in the Cbox billing
  service.

[0.1.0]: https://github.com/cboxdk/laravel-webhook-signature/releases/tag/v0.1.0
