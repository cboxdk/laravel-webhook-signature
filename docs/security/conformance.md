---
title: Conformance
weight: 61
description: Which schemes are proven against published vectors, which are round-trip only, and why the distinction matters.
---

# Conformance

## Why this page exists

A round-trip test — sign, then verify with the same code — passes even when the canonical
string is wrong, because both halves are wrong in the same way. It proves self-consistency,
not conformance.

The test that catches a misread specification is one where the expected signature was
produced by someone else's implementation. Those are not available for every provider, so
this page says plainly which schemes have one and which do not.

## Verified against a published vector

| Scheme | Source of the vector |
|---|---|
| `github` | The worked example in GitHub's webhook documentation |
| `slack` | The worked example in Slack's request-signing documentation |
| `standard-webhooks` | The test vector published with the specification |
| `twilio` | The worked example in Twilio's security documentation |

Plus the primitive itself: `Support\Hmac` is checked against **RFC 4231** HMAC-SHA256 test
cases 1, 2 and 4. That pins the one thing whose failure would break every driver at once.

These live in `tests/Feature/PublishedVectorsTest.php`. Each asserts a signature string
this package did not produce.

## Round-trip and tampering coverage only

| Scheme | Coverage |
|---|---|
| `stripe` | Round trip, multi-signature rotation, tolerance window, tampering |
| `shopify` | Round trip, hex-vs-base64 rejection, tampering |
| `mailgun` | Round trip against a hand-built payload, malformed-body rejection |
| `cbox` | Round trip, tolerance window, tampering |
| `hmac` (generic) | Round trip across digests and encodings, definition validation |

These are implemented from the providers' published descriptions of their format, and
tested for self-consistency and for refusing tampered input — but no third-party-produced
signature is asserted against.

**In practice** that means a specification we misread would produce a scheme that is
internally consistent and rejects every genuine delivery. That is a loud failure rather
than a silent one — you would find it during integration, not in an incident — but it is a
weaker guarantee than the schemes above, and it should not be described as equivalent.

If you have a captured, genuine delivery for any of these, a vector contributed to the test
suite is the most valuable thing you can send us.

## What "verified" does and does not mean

It means: given the same inputs, this implementation produces the byte string that
provider's own implementation produced.

It does not mean the package has had a third-party security audit, holds any certification,
or has been assessed against any standards framework. None of those have happened, and none
are claimed anywhere in this repository.

## The cryptography itself

Nothing here is hand-rolled. Every MAC is computed with PHP's `hash_hmac()` and compared
with `hash_equals()` — both from the standard `hash` extension. `Support\Hmac` is the only
class that calls either, so the constant-time comparison and the no-early-exit loop over
configured secrets are properties of one file rather than of eight.

Algorithms are pinned per scheme and never read off the wire. GitHub's legacy SHA-1 header
is refused rather than accepted alongside SHA-256, because honouring both would let a caller
choose which algorithm to be verified under.
