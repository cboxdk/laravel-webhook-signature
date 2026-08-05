---
title: Debugging a failed verification
weight: 33
description: The five real causes, in the order they actually occur, and how to tell them apart.
---

# Debugging a failed verification

Start with the failure reason. Every refusal carries one, and it narrows the search
immediately:

```php
try {
    $verified = Webhooks::verify('github', WebhookMessage::fromRequest($request));
} catch (SignatureVerificationFailed $e) {
    Log::warning('Webhook refused', $e->context());
    // ['scheme' => 'github', 'reason' => 'signature_mismatch', 'configuration_fault' => false]
}
```

The middleware logs this for you at warning level.

| Reason | What it means |
|---|---|
| `no_secret_configured` | Ours. The endpoint has no usable secret — usually an unset env var |
| `missing_signature` | The header was absent entirely |
| `malformed_signature` | Present but unparseable, or the wrong encoding/length |
| `unsupported_version` | A version marker this scheme does not implement |
| `missing_timestamp` / `malformed_timestamp` | The timestamp was absent or not a unix timestamp |
| `stale_timestamp` / `future_timestamp` | Outside the window — look at clocks first |
| `signature_mismatch` | The MAC did not match any configured secret |
| `replayed` | Already processed, per the replay guard |

## `signature_mismatch` — the five causes

In the order they actually occur:

### 1. The body was modified before verification

By far the most common. A MAC is computed over bytes, so decoding JSON and re-encoding it
changes key order, unicode escaping and whitespace, and nothing matches.

Check for middleware that reads and rewrites the body ahead of `webhook.signature`. Confirm
the raw body is intact:

```php
Log::debug('raw body', ['sha256' => hash('sha256', $request->getContent())]);
```

Compare that against the same digest computed by the sender. If they differ, the bytes
changed in transit and the signature is a symptom, not the cause.

### 2. The wrong secret

Endpoint secret vs API key vs account token — providers offer several and they look alike.
Check for whitespace from a copy-paste, and for a `.env` value that never made it into a
cached config (`php artisan config:clear`).

For Standard Webhooks specifically: paste the `whsec_…` string verbatim. The scheme strips
and decodes the prefix itself.

### 3. Test vs live credentials

Stripe test mode and live mode have different webhook secrets. So do most providers'
sandboxes. An endpoint that verifies in staging and fails in production is usually this.

### 4. Twilio only: the URL

The signature covers the request URL. Behind a load balancer with `TrustProxies`
unconfigured, the URL your application reconstructs is not the one Twilio dialled — wrong
scheme (`http` vs `https`), wrong host, or a dropped port. Fix trusted proxies before
looking anywhere else.

### 5. Genuinely someone else

If the above are all clean and the volume is low, this is what a rejection is supposed to
look like. That is the control doing its job.

## `stale_timestamp` — check the clock

Almost always host clock drift rather than a real replay. Confirm NTP is running and
compare the server clock against the timestamp in the delivery. A server minutes behind
rejects genuine deliveries as future-dated; one minutes ahead rejects them as stale.

The second cause is a retry storm: a provider retrying a delivery from an hour ago will
legitimately fall outside the window. Widen `tolerance` only if you understand which of the
two you are looking at — a wider window is a weaker replay defence.

## Reproduce it locally

```bash
php artisan webhook:sign github --body='{"action":"opened"}' --curl
```

Signs with the endpoint's real secret and prints a runnable curl command. If that verifies
against your local route and the provider's delivery does not, the difference is in
transport or configuration rather than in the signing.

## Confirm the control still works

```php
$this->postUnsignedWebhook('/webhooks/github', ['action' => 'opened'])
    ->assertUnauthorized();
```

Worth having in the suite permanently. A verification that has been accidentally disabled
looks exactly like one that is working, right up until it does not.
