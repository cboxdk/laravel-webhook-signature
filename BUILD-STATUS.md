# Build status

Living record of what is done, what is deliberately absent, and what is open. Kept current
so scope and gaps stay auditable.

## Verification gate

All green as of the last commit:

| Check | Status |
|---|---|
| `pint --test` | pass |
| `phpstan analyse` (level max, larastan) | pass, no baseline, no ignores |
| `pest` | 187 passed, including architecture rules |
| coverage (CI, PCOV) | **95.3%**, gated at 90 |
| mutation score (CI) | **71.1%** — 684 tested, 282 survived, reported not gated |
| `composer audit --no-dev` | no advisories |
| `composer license-check` | 73 production dependencies, all permissive |
| `composer sbom` | CycloneDX 1.5, committed, not stale |

## Complete

**Schemes** — `github`, `stripe`, `slack`, `shopify`, `standard-webhooks`, `twilio`,
`mailgun`, `postal`, `cbox`, plus a config-driven generic HMAC driver. `postal` is
asymmetric (RSA against a public key) with explicit downgrade refusal.

**Verification** — endpoints binding scheme to secrets, two-sided tolerance window,
deny-by-default at every lookup, typed failure reasons, route middleware with a 401/500
split by fault.

**Rotation** — secret sets, no early exit on match, `secretId` reported back.

**Replay** — timestamp binding, optional single-use enforcement, cache-backed guard with an
atomic `add`, per-endpoint opt-out.

**Outbound** — send-time signing via Guzzle middleware, so signed bytes are sent bytes;
correct for URL-signing schemes by construction.

**Testing** — `InteractsWithWebhookSignatures`, `FrozenClock`, `ArrayReplayGuard`, all
dogfooded by this suite. Architecture tests enforce the claims the security docs make:
cryptography confined to `Support\Hmac` and `Support\Rsa`, no naive comparison reachable
from a scheme, contracts free of implementation dependencies, nothing sealed with `final`.

**Observability** — `WebhookVerified` and `WebhookRefused` events carry the typed failure
reason, so a host can page on a configuration fault and merely count a forgery.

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

- **Mutation score is 71.1%, against 95.3% line coverage.** The suite executes almost
  everything and constrains rather less. The 282 surviving mutations are not evenly
  spread — roughly 45% sit in the two console commands and the testing trait, where a
  survivor usually means an unasserted output string rather than unconstrained logic. The
  ones that matter cluster in `HmacScheme` (22), `WebhookSignatureManager` (18) and
  `StandardWebhooksScheme` (17).

  The window-boundary survivors in `Support\Timestamp` are closed: mutation testing found
  that the suite only ever tested "well inside" and "well outside" the tolerance window, so
  an off-by-one on either edge survived — which would silently widen or narrow the replay
  window. Both edges and a zero tolerance are now pinned exactly.

  The rest is measured and open. The threshold is deliberately not gated yet: setting it at
  71% would enshrine the current state as the target.
- **Replay-guard concurrency is unproven.** `CacheReplayGuard` relies on `add()` being a
  store-level compare-and-set; the tests prove the semantics but cannot reproduce two
  simultaneous deliveries in one process. The claim rests on the cache driver's contract.
- **`main` is unprotected.** No required reviews or required status checks, and everything
  so far was pushed directly to it. A decision for Sylvester rather than a defect.
- **No mutation testing.** `pest-plugin-mutate` is installed but needs a coverage driver
  (Xdebug or PCOV), which is not present locally and CI runs with `coverage: none`. The
  suite's assertion strength is therefore unmeasured. Adding PCOV to one CI cell would
  close this.
- **Not on Packagist.** Tagged and released on GitHub as v0.1.0; the Packagist
  submission is a separate, explicitly-authorised step and has not been made.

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

- **`SECURITY.md` promised a reporting channel that did not exist.** It directed
  researchers to GitHub private vulnerability reporting while the setting was **disabled**
  on the repository — the exact fabricated-trust failure the standards warn about, and one
  that would have pushed a real report into a public issue. Now enabled and verified.

- **`X-Cbox-Timestamp` was an undocumented footgun.** The scheme correctly ignores it and
  reads `t=` from inside the signature, but the header is emitted and nothing signs it, so
  a hand-written receiver reading it would hand an attacker control of the freshness check.
  Now stated in the scheme docblock and in the scheme docs, with the contrast against
  Slack's header — which *is* read, because it is part of the signed string.

- **Secret leakage through serialization (real bug, found by probing rather than
  reasoning).** `Secret` redacted `__toString` and `__debugInfo` and the suite asserted
  exactly those two — while `json_encode()` returned the value verbatim, which is the path
  a JSON log formatter takes, and `serialize()` did the same for queue payloads. Now
  covered by `JsonSerializable` and a throwing `__serialize()`, with a test per path
  including one pinning the `var_export` hole that cannot be closed.

- **Conformance gap closed.** Every bundled scheme is now tested against a signature
  produced by a foreign implementation — provider SDKs for `stripe`, `shopify` and
  `mailgun`, the reference library for `standard-webhooks`, the openssl CLI for `postal`,
  and the independently written signer deployed in cbox-billing for `cbox`. Each was also
  checked in reverse at capture time, and the Shopify check was confirmed to reject a
  forgery so the vendor validator was demonstrably running. Vectors are pinned into the
  suite, so no network or vendor dependency is needed to run them. The generic `hmac`
  driver has no provider and therefore no foreign implementation to check against; that
  limit is stated rather than papered over.

- **Dependency graph is honest.** `guzzlehttp/promises` and `psr/http-message` are now
  declared, since the outbound middleware type-hints against them. Both were already
  resolved as production dependencies via Laravel's HTTP client, so the tree did not change
  — only the declaration. Note this diverges from `cboxdk/laravel-ssrf`, which references
  the same interfaces without declaring them; that is a gap there, not a pattern to keep.
