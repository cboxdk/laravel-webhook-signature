<?php

declare(strict_types=1);

use Cbox\WebhookSignature\Enums\Digest;
use Cbox\WebhookSignature\Enums\Encoding;
use Cbox\WebhookSignature\Enums\FailureReason;
use Cbox\WebhookSignature\Exceptions\SignatureVerificationFailed;
use Cbox\WebhookSignature\Schemes\GithubScheme;
use Cbox\WebhookSignature\Schemes\MailgunScheme;
use Cbox\WebhookSignature\Schemes\ShopifyScheme;
use Cbox\WebhookSignature\Schemes\SlackScheme;
use Cbox\WebhookSignature\Schemes\StandardWebhooksScheme;
use Cbox\WebhookSignature\Schemes\StripeScheme;
use Cbox\WebhookSignature\Schemes\TwilioScheme;
use Cbox\WebhookSignature\Support\Hmac;
use Cbox\WebhookSignature\ValueObjects\Headers;
use Cbox\WebhookSignature\ValueObjects\Secret;
use Cbox\WebhookSignature\ValueObjects\SecretSet;
use Cbox\WebhookSignature\ValueObjects\VerificationContext;
use Cbox\WebhookSignature\ValueObjects\WebhookMessage;

/**
 * The per-provider details that a generic HMAC implementation gets wrong.
 *
 * Each of these corresponds to a specific way an integration fails in production, usually
 * with a symptom that points nowhere near the cause.
 */
it('refuses GitHub\'s legacy SHA-1 header rather than honouring the weaker algorithm', function () {
    // Accepting both headers would let a caller choose which algorithm to be verified
    // under, which is the shape of an algorithm-confusion attack.
    $body = '{"action":"opened"}';

    expect(fn () => (new GithubScheme)->verify(
        WebhookMessage::make($body, ['X-Hub-Signature' => 'sha1='.hash_hmac('sha1', $body, 'secret')]),
        SecretSet::of('secret'),
        new VerificationContext(now: 1_700_000_000),
    ))->toThrow(SignatureVerificationFailed::class);
});

it('finds the signature header whatever case it arrives in', function (string $header) {
    // Proxies rewrite header casing in transit; a case-sensitive lookup is a silent
    // verification failure that reproduces on no developer machine.
    $body = '{"action":"opened"}';
    $signature = 'sha256='.Hmac::compute($body, 'secret', Digest::Sha256, Encoding::Hex);

    $verified = (new GithubScheme)->verify(
        WebhookMessage::make($body, [$header => $signature]),
        SecretSet::of('secret'),
        new VerificationContext(now: 1_700_000_000),
    );

    expect($verified->scheme)->toBe('github');
})->with(['X-Hub-Signature-256', 'x-hub-signature-256', 'X-HUB-SIGNATURE-256', 'X-Hub-Signature-256 ']);

it('rejects a Shopify signature sent as hex instead of base64', function () {
    $body = '{"id":1}';

    expect(fn () => (new ShopifyScheme)->verify(
        WebhookMessage::make($body, [
            'X-Shopify-Hmac-Sha256' => Hmac::compute($body, 'secret', Digest::Sha256, Encoding::Hex),
        ]),
        SecretSet::of('secret'),
        new VerificationContext(now: 1_700_000_000),
    ))->toThrow(SignatureVerificationFailed::class);
});

it('accepts the legacy svix-* header names', function () {
    // Senders migrated to the webhook-* names at different times; both are in the wild.
    $secret = 'whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw';
    $key = base64_decode(substr($secret, 6), true) ?: '';
    $body = '{"test": 2432232314}';
    $id = 'msg_1';
    $ts = 1_700_000_000;

    $verified = (new StandardWebhooksScheme)->verify(
        WebhookMessage::make($body, [
            'svix-id' => $id,
            'svix-timestamp' => (string) $ts,
            'svix-signature' => 'v1,'.Hmac::compute("$id.$ts.$body", $key, Digest::Sha256, Encoding::Base64),
        ]),
        SecretSet::of($secret),
        new VerificationContext($ts),
    );

    expect($verified->eventId)->toBe('msg_1');
});

it('ignores signature versions it does not implement rather than trusting them', function () {
    $body = '{"test":1}';
    $ts = 1_700_000_000;

    try {
        (new StandardWebhooksScheme)->verify(
            WebhookMessage::make($body, [
                'webhook-id' => 'msg_1',
                'webhook-timestamp' => (string) $ts,
                'webhook-signature' => 'v2,'.base64_encode(str_repeat("\x00", 32)),
            ]),
            SecretSet::of('whsec_'.base64_encode('key')),
            new VerificationContext($ts),
        );

        throw new RuntimeException('A v2-only signature should not verify.');
    } catch (SignatureVerificationFailed $e) {
        expect($e->reason)->toBe(FailureReason::UnsupportedVersion);
    }
});

it('refuses a Stripe header with no v1 entry', function () {
    expect(fn () => (new StripeScheme)->verify(
        WebhookMessage::make('{}', ['Stripe-Signature' => 't=1700000000,v0=deadbeef']),
        SecretSet::of('secret'),
        new VerificationContext(now: 1_700_000_000),
    ))->toThrow(SignatureVerificationFailed::class);
});

it('refuses a Slack signature carrying the wrong version marker', function () {
    $body = 'command=%2Fdeploy';
    $ts = 1_700_000_000;

    try {
        (new SlackScheme)->verify(
            WebhookMessage::make($body, [
                'X-Slack-Request-Timestamp' => (string) $ts,
                'X-Slack-Signature' => 'v1='.Hmac::compute("v0:$ts:$body", 'secret', Digest::Sha256, Encoding::Hex),
            ]),
            SecretSet::of('secret'),
            new VerificationContext($ts),
        );

        throw new RuntimeException('A v1-marked Slack signature should not verify.');
    } catch (SignatureVerificationFailed $e) {
        expect($e->reason)->toBe(FailureReason::UnsupportedVersion);
    }
});

it('refuses a Twilio callback when the URL is not supplied', function () {
    // Signing the empty string instead of the URL would "work" and verify nothing.
    try {
        (new TwilioScheme)->verify(
            new WebhookMessage('', new Headers(['X-Twilio-Signature' => base64_encode(str_repeat("\x00", 20))])),
            SecretSet::of('token'),
            new VerificationContext(now: 1_700_000_000),
        );

        throw new RuntimeException('A Twilio verification without a URL should be refused.');
    } catch (SignatureVerificationFailed $e) {
        expect($e->reason)->toBe(FailureReason::MissingUrl);
    }
});

it('sorts Twilio parameters bytewise, not numerically', function () {
    // PHP's default ksort compares numeric-looking keys as numbers, producing a different
    // canonical string than Twilio's byte-wise sort — and only for accounts whose
    // parameter names happen to be numeric.
    $scheme = new TwilioScheme;
    $message = WebhookMessage::make('', [], 'https://example.test/voice', ['10' => 'a', '9' => 'b', 'Z' => 'c']);

    $expected = base64_encode(hash_hmac('sha1', 'https://example.test/voice10a9bZc', 'token', true));

    expect($scheme->sign($message, new Secret('token'), 0)->get('X-Twilio-Signature'))
        ->toBe($expected);
});

it('verifies a Mailgun payload signed over its timestamp and token', function () {
    $key = 'the-signing-key';
    $timestamp = 1_700_000_000;
    $token = 'a1b2c3';

    $body = json_encode([
        'signature' => [
            'timestamp' => (string) $timestamp,
            'token' => $token,
            'signature' => hash_hmac('sha256', $timestamp.$token, $key),
        ],
        'event-data' => ['event' => 'delivered'],
    ]) ?: '{}';

    $verified = (new MailgunScheme)->verify(
        WebhookMessage::make($body),
        SecretSet::of($key),
        new VerificationContext($timestamp),
    );

    // The payload itself is not signed — only the token is — so the token is the only
    // meaningful replay key, and that is what the scheme surfaces.
    expect($verified->eventId)->toBe($token)
        ->and($verified->timestamp)->toBe($timestamp);
});

it('refuses a Mailgun payload that is not JSON', function () {
    try {
        (new MailgunScheme)->verify(
            WebhookMessage::make('not json at all'),
            SecretSet::of('key'),
            new VerificationContext(now: 1_700_000_000),
        );

        throw new RuntimeException('A non-JSON Mailgun payload should be refused.');
    } catch (SignatureVerificationFailed $e) {
        expect($e->reason)->toBe(FailureReason::MalformedBody);
    }
});

it('never puts secret-derived material in the failure message', function () {
    $e = SignatureVerificationFailed::because(FailureReason::SignatureMismatch, 'github');

    expect($e->getMessage())->toBe('[github] The signature did not match any configured secret.')
        ->and($e->context())->toBe([
            'scheme' => 'github',
            'reason' => 'signature_mismatch',
            'configuration_fault' => false,
        ]);
});
