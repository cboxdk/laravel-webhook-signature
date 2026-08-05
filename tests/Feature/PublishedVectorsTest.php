<?php

declare(strict_types=1);

use Cbox\WebhookSignature\Enums\Digest;
use Cbox\WebhookSignature\Enums\Encoding;
use Cbox\WebhookSignature\Exceptions\SignatureVerificationFailed;
use Cbox\WebhookSignature\Schemes\GithubScheme;
use Cbox\WebhookSignature\Schemes\SlackScheme;
use Cbox\WebhookSignature\Schemes\StandardWebhooksScheme;
use Cbox\WebhookSignature\Schemes\TwilioScheme;
use Cbox\WebhookSignature\Support\Hmac;
use Cbox\WebhookSignature\ValueObjects\SecretSet;
use Cbox\WebhookSignature\ValueObjects\VerificationContext;
use Cbox\WebhookSignature\ValueObjects\WebhookMessage;

/**
 * Conformance against signatures published by the providers themselves.
 *
 * A round-trip test — sign, then verify with the same code — passes even when the
 * canonical string is wrong, because both halves are wrong in the same way. It proves
 * self-consistency, not conformance. These vectors are the ones that would actually catch
 * a misread specification, because the expected signature was produced by someone else's
 * implementation.
 *
 * Four of the eight bundled schemes have a published vector to check against. The others
 * are covered by round-trip and tampering tests only, and docs/security/conformance.md
 * says so plainly rather than implying the whole set is verified to the same standard.
 */
it('matches the HMAC-SHA256 vectors from RFC 4231', function (string $key, string $data, string $expected) {
    // The primitive underneath every scheme. Cheap to assert, and it pins the one thing
    // that would break every driver at once.
    expect(Hmac::compute($data, $key, Digest::Sha256, Encoding::Hex))->toBe($expected);
})->with([
    'case 1' => [str_repeat("\x0b", 20), 'Hi There', 'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7'],
    'case 2' => ['Jefe', 'what do ya want for nothing?', '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843'],
    'case 4' => [
        implode('', array_map(chr(...), range(1, 25))),
        str_repeat("\xcd", 50),
        '82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b',
    ],
]);

it('verifies the worked example from GitHub\'s webhook documentation', function () {
    $verified = (new GithubScheme)->verify(
        WebhookMessage::make('Hello, World!', [
            'X-Hub-Signature-256' => 'sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17',
        ]),
        SecretSet::of("It's a Secret to Everybody"),
        new VerificationContext(now: 1_700_000_000),
    );

    expect($verified->scheme)->toBe('github')
        ->and($verified->body)->toBe('Hello, World!');
});

it('verifies the worked example from Slack\'s request-signing documentation', function () {
    $body = 'token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&team_domain=testteamnow'
        .'&channel_id=G8PSS9T3V&channel_name=foobar&user_id=U2CERLKJA&user_name=roadrunner'
        .'&command=%2Fwebhook-collect&text=&response_url=https%3A%2F%2Fhooks.slack.com%2F'
        .'commands%2FT1DC2JH3J%2F397700885554%2F96rGlfmibIGlgcZRskXaIFfN'
        .'&trigger_id=398738663015.47445629121.803a0bc887a14d10d2c447fce8b6703c';

    $verified = (new SlackScheme)->verify(
        WebhookMessage::make($body, [
            'X-Slack-Request-Timestamp' => '1531420618',
            'X-Slack-Signature' => 'v0=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503',
        ]),
        SecretSet::of('8f742231b10e8888abcd99yyyzzz85a5'),
        // The vector is from 2018, so verification is evaluated at the instant it was
        // signed. That is the point of an injectable clock rather than a disabled window.
        new VerificationContext(now: 1_531_420_618),
    );

    expect($verified->timestamp)->toBe(1_531_420_618);
});

it('verifies the test vector published with the Standard Webhooks specification', function () {
    $verified = (new StandardWebhooksScheme)->verify(
        WebhookMessage::make('{"test": 2432232314}', [
            'webhook-id' => 'msg_p5jXN8AQM9LWM0D4loKWxJek',
            'webhook-timestamp' => '1614265330',
            'webhook-signature' => 'v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=',
        ]),
        SecretSet::of('whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw'),
        new VerificationContext(now: 1_614_265_330),
    );

    // Proves the whsec_ prefix was stripped and the remainder base64-decoded into the HMAC
    // key. Using the printable secret verbatim produces a stable, wrong signature.
    expect($verified->eventId)->toBe('msg_p5jXN8AQM9LWM0D4loKWxJek');
});

it('verifies the worked example from Twilio\'s security documentation', function () {
    $verified = (new TwilioScheme)->verify(
        WebhookMessage::make(
            body: '',
            headers: ['X-Twilio-Signature' => 'L/OH5YylLD5NRKLltdqwSvS0BnU='],
            url: 'https://example.com/myapp.php?foo=1&bar=2',
            formParameters: [
                'CallSid' => 'CA1234567890ABCDE',
                'Caller' => '+14158675310',
                'Digits' => '1234',
                'From' => '+14158675310',
                'To' => '+18005551212',
            ],
        ),
        SecretSet::of('12345'),
        new VerificationContext(now: 1_700_000_000),
    );

    expect($verified->scheme)->toBe('twilio');
});

it('rejects the Standard Webhooks vector when the secret prefix is mishandled', function () {
    // Guards the exact mistake the vector exists to catch: treating the printable secret
    // as the key. If this ever passes, the decode has been dropped.
    expect(fn () => (new StandardWebhooksScheme)->verify(
        WebhookMessage::make('{"test": 2432232314}', [
            'webhook-id' => 'msg_p5jXN8AQM9LWM0D4loKWxJek',
            'webhook-timestamp' => '1614265330',
            'webhook-signature' => 'v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=',
        ]),
        SecretSet::of('MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw'),
        new VerificationContext(now: 1_614_265_330),
    ))->toThrow(SignatureVerificationFailed::class);
});
