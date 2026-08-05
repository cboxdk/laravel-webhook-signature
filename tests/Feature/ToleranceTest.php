<?php

declare(strict_types=1);

use Cbox\WebhookSignature\Enums\Digest;
use Cbox\WebhookSignature\Enums\Encoding;
use Cbox\WebhookSignature\Enums\FailureReason;
use Cbox\WebhookSignature\Exceptions\SignatureVerificationFailed;
use Cbox\WebhookSignature\Schemes\CboxScheme;
use Cbox\WebhookSignature\Schemes\GithubScheme;
use Cbox\WebhookSignature\Schemes\StripeScheme;
use Cbox\WebhookSignature\Support\Hmac;
use Cbox\WebhookSignature\ValueObjects\Secret;
use Cbox\WebhookSignature\ValueObjects\SecretSet;
use Cbox\WebhookSignature\ValueObjects\VerificationContext;
use Cbox\WebhookSignature\ValueObjects\WebhookMessage;

/**
 * The tolerance window, which is the only replay defence available without a shared
 * store.
 *
 * Its job is to put an expiry on a captured delivery. A MAC over the body alone says
 * nothing about when the body was signed, so without a timestamp in the signed bytes a
 * captured request stays valid indefinitely.
 */
function stripeMessage(string $body, int $timestamp, string $secret): WebhookMessage
{
    return WebhookMessage::make($body, [
        'Stripe-Signature' => sprintf(
            't=%d,v1=%s',
            $timestamp,
            Hmac::compute($timestamp.'.'.$body, $secret, Digest::Sha256, Encoding::Hex),
        ),
    ]);
}

it('accepts a delivery inside the window', function () {
    $verified = (new StripeScheme)->verify(
        stripeMessage('{"id":"evt_1"}', 1_700_000_000, 'secret'),
        SecretSet::of('secret'),
        new VerificationContext(now: 1_700_000_200, toleranceSeconds: 300),
    );

    expect($verified->timestamp)->toBe(1_700_000_000);
});

it('refuses a delivery older than the window', function () {
    expect(fn () => (new StripeScheme)->verify(
        stripeMessage('{"id":"evt_1"}', 1_700_000_000, 'secret'),
        SecretSet::of('secret'),
        new VerificationContext(now: 1_700_000_301, toleranceSeconds: 300),
    ))->toThrow(SignatureVerificationFailed::class);
});

it('refuses a delivery dated too far in the future', function () {
    // A one-sided window is not a window: a sender who post-dates a delivery could
    // otherwise mint one that stays valid for as long as they chose.
    try {
        (new StripeScheme)->verify(
            stripeMessage('{"id":"evt_1"}', 1_700_000_900, 'secret'),
            SecretSet::of('secret'),
            new VerificationContext(now: 1_700_000_000, toleranceSeconds: 300),
        );

        throw new RuntimeException('Verification should not have succeeded.');
    } catch (SignatureVerificationFailed $e) {
        expect($e->reason)->toBe(FailureReason::FutureTimestamp);
    }
});

it('refuses a timestamp that is not a unix timestamp', function (string $timestamp) {
    // Not is_numeric(): that accepts "1e9" and " 12", both of which cast to something the
    // window check would then treat as a valid instant.
    expect(fn () => (new CboxScheme)->verify(
        WebhookMessage::make('{}', ['X-Cbox-Signature' => 't='.$timestamp.',v1='.str_repeat('a', 64)]),
        SecretSet::of('secret'),
        new VerificationContext(now: 1_700_000_000),
    ))->toThrow(SignatureVerificationFailed::class);
})->with(['1e9', ' 1700000000', '17.5', '0x64', '-1700000000', 'now']);

it('cannot be given a window it has nothing to check against', function () {
    // GitHub binds no timestamp, so the scheme reports no default rather than implying a
    // replay window it cannot enforce. Saying otherwise in the docs would be the claim
    // this assertion exists to prevent.
    expect((new GithubScheme)->defaultTolerance())->toBeNull()
        ->and((new StripeScheme)->defaultTolerance())->toBe(300);
});

it('can have the window disabled for a replay of recorded traffic', function () {
    $verified = (new StripeScheme)->verify(
        stripeMessage('{"id":"evt_1"}', 1_600_000_000, 'secret'),
        SecretSet::of(new Secret('secret')),
        new VerificationContext(now: 1_700_000_000, toleranceSeconds: null),
    );

    expect($verified->timestamp)->toBe(1_600_000_000);
});

it('treats the window as inclusive at both edges, exactly', function (int $offset, bool $accepted) {
    // Mutation testing surfaced these: incrementing or decrementing the boundary in
    // Support\Timestamp survived, because the suite only ever tested "well inside" and
    // "well outside". An off-by-one here silently widens or narrows the replay window.
    $signedAt = 1_700_000_000;
    $verify = fn (): mixed => (new StripeScheme)->verify(
        stripeMessage('{"id":"evt_1"}', $signedAt, 'secret'),
        SecretSet::of('secret'),
        new VerificationContext(now: $signedAt + $offset, toleranceSeconds: 300),
    );

    $accepted
        ? expect($verify()->timestamp)->toBe($signedAt)
        : expect($verify)->toThrow(SignatureVerificationFailed::class);
})->with([
    'one second inside the past edge' => [299, true],
    'exactly on the past edge' => [300, true],
    'one second past the past edge' => [301, false],
    'one second inside the future edge' => [-299, true],
    'exactly on the future edge' => [-300, true],
    'one second past the future edge' => [-301, false],
    'signed at this very instant' => [0, true],
]);

it('applies a zero tolerance as exactly zero, not as no window', function () {
    // A window of 0 must mean "this instant only" — reading it as "unlimited" would turn
    // the strictest configuration into the weakest.
    $signedAt = 1_700_000_000;

    expect((new StripeScheme)->verify(
        stripeMessage('{}', $signedAt, 'secret'),
        SecretSet::of('secret'),
        new VerificationContext(now: $signedAt, toleranceSeconds: 0),
    )->timestamp)->toBe($signedAt);

    expect(fn () => (new StripeScheme)->verify(
        stripeMessage('{}', $signedAt, 'secret'),
        SecretSet::of('secret'),
        new VerificationContext(now: $signedAt + 1, toleranceSeconds: 0),
    ))->toThrow(SignatureVerificationFailed::class);
});
