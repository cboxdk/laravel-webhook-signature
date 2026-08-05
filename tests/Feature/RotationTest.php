<?php

declare(strict_types=1);

use Cbox\WebhookSignature\Enums\Digest;
use Cbox\WebhookSignature\Enums\Encoding;
use Cbox\WebhookSignature\Enums\FailureReason;
use Cbox\WebhookSignature\Exceptions\SignatureVerificationFailed;
use Cbox\WebhookSignature\Schemes\GithubScheme;
use Cbox\WebhookSignature\Schemes\StripeScheme;
use Cbox\WebhookSignature\Support\Hmac;
use Cbox\WebhookSignature\ValueObjects\Secret;
use Cbox\WebhookSignature\ValueObjects\SecretSet;
use Cbox\WebhookSignature\ValueObjects\VerificationContext;
use Cbox\WebhookSignature\ValueObjects\WebhookMessage;

/**
 * Secret rotation — the part of running webhooks in production that nothing else covers.
 *
 * The sender and the receiver are separate systems on separate deploy schedules, so a
 * rotation is never atomic. There is always a window in which some deliveries carry the
 * old signature and some the new one. A receiver holding a single secret drops one half of
 * that traffic, which is why the configuration takes a set.
 */
it('accepts a delivery signed with either of two live secrets', function (string $signWith) {
    $scheme = new GithubScheme;
    $body = '{"action":"opened"}';

    $signature = 'sha256='.Hmac::compute($body, $signWith, Digest::Sha256, Encoding::Hex);

    $verified = $scheme->verify(
        WebhookMessage::make($body, ['X-Hub-Signature-256' => $signature]),
        SecretSet::fromConfig(['rotated-2026-08' => 'the-new-secret', 'legacy' => 'the-old-secret']),
        new VerificationContext(now: 1_700_000_000),
    );

    expect($verified->scheme)->toBe('github');
})->with([
    'the new secret' => 'the-new-secret',
    'the old secret' => 'the-old-secret',
]);

it('reports which secret verified, so the old one can be retired safely', function () {
    // This is the operational signal a rotation actually turns on: until every delivery
    // reports the new label, removing the old secret would start dropping events.
    $body = '{"action":"opened"}';
    $signature = 'sha256='.Hmac::compute($body, 'the-new-secret', Digest::Sha256, Encoding::Hex);

    $verified = (new GithubScheme)->verify(
        WebhookMessage::make($body, ['X-Hub-Signature-256' => $signature]),
        SecretSet::fromConfig(['rotated-2026-08' => 'the-new-secret', 'legacy' => 'the-old-secret']),
        new VerificationContext(now: 1_700_000_000),
    );

    expect($verified->secretId)->toBe('rotated-2026-08');
});

it('accepts a Stripe header carrying several signatures, as a sender mid-rotation sends', function () {
    $scheme = new StripeScheme;
    $now = 1_700_000_000;
    $body = '{"id":"evt_123","type":"invoice.paid"}';

    // Stripe signs the same body under every active secret and sends them together. A
    // verifier that reads only the first v1 rejects whichever half is not listed first.
    $header = sprintf(
        't=%d,v1=%s,v1=%s',
        $now,
        Hmac::compute($now.'.'.$body, 'a-secret-we-do-not-have', Digest::Sha256, Encoding::Hex),
        Hmac::compute($now.'.'.$body, 'the-secret-we-do-have', Digest::Sha256, Encoding::Hex),
    );

    $verified = $scheme->verify(
        WebhookMessage::make($body, ['Stripe-Signature' => $header]),
        SecretSet::of(new Secret('the-secret-we-do-have', 'live')),
        new VerificationContext($now),
    );

    expect($verified->secretId)->toBe('live')
        ->and($verified->eventId)->toBe('evt_123');
});

it('refuses everything when no secret is configured', function () {
    // The failure mode this guards is an unset environment variable. Treating an empty
    // secret as "verification disabled" would turn a deploy mistake into an open endpoint.
    $body = '{"action":"opened"}';

    try {
        (new GithubScheme)->verify(
            WebhookMessage::make($body, ['X-Hub-Signature-256' => 'sha256='.str_repeat('a', 64)]),
            SecretSet::fromConfig(['' => '', 'also-empty' => null]),
            new VerificationContext(now: 1_700_000_000),
        );

        throw new RuntimeException('Verification should not have succeeded.');
    } catch (SignatureVerificationFailed $e) {
        expect($e->reason)->toBe(FailureReason::NoSecretConfigured)
            ->and($e->reason->isConfigurationFault())->toBeTrue();
    }
});

it('never leaks the secret through a string cast or a dump', function () {
    $secret = new Secret('super-sensitive-value', 'live');

    expect((string) $secret)->toBe('[redacted]')
        ->and($secret->__debugInfo())->toBe(['id' => 'live', 'value' => '[redacted]'])
        ->and(print_r($secret, true))->not->toContain('super-sensitive-value');
});

it('does not stop at the first secret that matches', function () {
    // Running the full set keeps the work independent of which secret verified, so the
    // response time does not say whether the sender has rotated yet.
    $secrets = SecretSet::of(new Secret('first', 'a'), new Secret('second', 'b'), new Secret('third', 'c'));
    $seen = [];

    $matched = Hmac::match(
        $secrets,
        function (Secret $secret) use (&$seen): string {
            $seen[] = $secret->id;

            return $secret->value === 'first' ? 'match' : 'no-match';
        },
        ['match'],
    );

    expect($matched?->id)->toBe('a')
        ->and($seen)->toBe(['a', 'b', 'c']);
});
