# Build status

Living record of what is done, what is deliberately absent, and what is open. Kept current
so scope and gaps stay auditable.

## Verification gate

All green as of the last commit:

| Check | Status |
|---|---|
| `pint --test` | pass |
| `phpstan analyse` (level max, larastan) | pass, no baseline, no ignores |
| `pest` | 118 passed |
| `composer audit --no-dev` | no advisories |
| `composer license-check` | 73 production dependencies, all permissive |
| `composer sbom` | CycloneDX 1.5, committed, not stale |

## Complete

**Schemes** — `github`, `stripe`, `slack`, `shopify`, `standard-webhooks`, `twilio`,
`mailgun`, `cbox`, plus a config-driven generic HMAC driver.

**Verification** — endpoints binding scheme to secrets, two-sided tolerance window,
deny-by-default at every lookup, typed failure reasons, route middleware with a 401/500
split by fault.

**Rotation** — secret sets, no early exit on match, `secretId` reported back.

**Replay** — timestamp binding, optional single-use enforcement, cache-backed guard with an
atomic `add`, per-endpoint opt-out.

**Outbound** — send-time signing via Guzzle middleware, so signed bytes are sent bytes;
correct for URL-signing schemes by construction.

**Testing** — `InteractsWithWebhookSignatures`, `FrozenClock`, `ArrayReplayGuard`, all
dogfooded by this suite.

**Docs** — topic-folder layout, `_index.md` in every folder, frontmatter on every file.

## Deliberately absent

- **No migrations, models, queued jobs or delivery storage.** Verification only.
- **No RSA/Ed25519 asymmetric schemes.** Nothing bundled needs one yet.
- **No rate limiting.** Laravel's throttle middleware or the edge.
- **No `array`/`file` replay driver offered for production.** Per-node memory cannot
  enforce single use across nodes.
- **No Twilio `bodySHA256` JSON-webhook variant.** Out of scope, and not silently treated
  as verified.

## Open

- **Conformance coverage is uneven.** `stripe`, `shopify`, `mailgun`, `cbox` and the
  generic driver have round-trip and tampering coverage but no third-party-produced vector.
  Documented in `docs/security/conformance.md`. Captured genuine deliveries would close it.
- **Not released.** No tag, no Packagist submission, no GitHub repository yet.

## Standards audit

Checked against the cboxdk package standards; nothing outstanding.

- Brand titles use "Cbox", never "Laravel <Name>". No `final` on any class.
- No `@phpstan-ignore`, no baseline, no `assert()`, and **no inline `@var` overrides** —
  the boundaries that used to need them (config reads, `json_decode`) now narrow for real
  via `Support\ConfigArray` and `Support\Json`, which also fixed a genuine bug: a JSON
  array was being presented as a string-keyed object.
- Every direct dependency verified live against Packagist for current major and caret
  coverage.
- Docs grade `complete`: `_index.md` in every folder, frontmatter on every file, no
  dangling links, no competitor references.

## Resolved

- **Dependency graph is honest.** `guzzlehttp/promises` and `psr/http-message` are now
  declared, since the outbound middleware type-hints against them. Both were already
  resolved as production dependencies via Laravel's HTTP client, so the tree did not change
  — only the declaration. Note this diverges from `cboxdk/laravel-ssrf`, which references
  the same interfaces without declaring them; that is a gap there, not a pattern to keep.
