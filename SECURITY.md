# Security

## Reporting a vulnerability

Use [GitHub's private vulnerability reporting](https://github.com/cboxdk/laravel-webhook-signature/security/advisories/new)
on this repository. Please do not open a public issue for a security problem.

This is a best-effort process run by a small team. There is no dedicated security mailbox,
no published response-time commitment, and no CVE issuance pipeline. Saying otherwise would
be worse than saying nothing, because a researcher would rely on it.

## Supported versions

The latest release. Fixes are not backported.

## What this package protects

A summary; [docs/security/threat-model.md](docs/security/threat-model.md) is the full
version.

- Forged deliveries from anyone not holding the secret.
- Tampering in transit — the MAC covers the exact bytes.
- Timing side channels: `hash_equals` everywhere, and every configured secret is evaluated
  without returning early on a match.
- Algorithm confusion: each scheme pins its digest, never reads it from the request, and
  GitHub's weaker legacy header is refused rather than accepted as an alternative.
- Replay, partially — see below.
- Configuration mistakes failing open: an endpoint with no secret refuses everything, and
  an unknown scheme or endpoint throws rather than falling back to a default.

## What it does not

- **A compromised secret.** Rotate it;
  [rotation is a first-class feature](docs/core-concepts/secret-rotation.md).
- **Replay for schemes with no timestamp.** GitHub, Shopify and Twilio bind no time into
  the signature, so a captured delivery stays cryptographically valid indefinitely.
  Single-use enforcement is the only defence, and it needs a shared cache store.
- **Replay when single-use enforcement is off** — which is the default, deliberately.
- **A malicious provider.** A signature proves who sent a payload, not that its contents
  are true.
- **Your own idempotency.** The replay guard refuses a duplicate delivery; it cannot know
  whether the work the first one triggered finished.
- **Denial of service.** Verification is cheap, but there is no rate limiting here.

## Conformance claims

`github`, `slack`, `standard-webhooks` and `twilio` are tested against signatures published
by those providers; the HMAC primitive is tested against RFC 4231 vectors. Every other
scheme has round-trip and tampering coverage only.

[docs/security/conformance.md](docs/security/conformance.md) states which is which. There
has been **no third-party security audit**, there is no certification, and no assessment
against any standards framework has been performed or is claimed.

## Cryptography

No cryptography is implemented here. Every MAC is computed with PHP's `hash_hmac()` and
compared with `hash_equals()`, both from the standard `hash` extension, and both calls live
in a single class (`Support\Hmac`) so no scheme can introduce a naive comparison or select
an algorithm from untrusted input.

## Operator responsibilities

- Keep the host clock accurate — the tolerance window compares against it.
- Use a cache store shared by every node if you enable replay protection.
- Keep secrets in environment variables, out of version control.
- Register the verification middleware ahead of anything that rewrites the request body.
- Configure trusted proxies if you verify Twilio, whose signature covers the request URL.
- Use HTTPS.
