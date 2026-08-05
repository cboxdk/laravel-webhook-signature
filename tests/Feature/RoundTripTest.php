<?php

declare(strict_types=1);

use Cbox\WebhookSignature\Contracts\SignatureScheme;
use Cbox\WebhookSignature\Contracts\SignsWebhooks;
use Cbox\WebhookSignature\Enums\Digest;
use Cbox\WebhookSignature\Enums\Encoding;
use Cbox\WebhookSignature\Exceptions\SignatureVerificationFailed;
use Cbox\WebhookSignature\Schemes\CboxScheme;
use Cbox\WebhookSignature\Schemes\GithubScheme;
use Cbox\WebhookSignature\Schemes\HmacScheme;
use Cbox\WebhookSignature\Schemes\ShopifyScheme;
use Cbox\WebhookSignature\Schemes\SlackScheme;
use Cbox\WebhookSignature\Schemes\StandardWebhooksScheme;
use Cbox\WebhookSignature\Schemes\StripeScheme;
use Cbox\WebhookSignature\Schemes\TwilioScheme;
use Cbox\WebhookSignature\ValueObjects\Secret;
use Cbox\WebhookSignature\ValueObjects\SecretSet;
use Cbox\WebhookSignature\ValueObjects\VerificationContext;
use Cbox\WebhookSignature\ValueObjects\WebhookMessage;

/**
 * Every signing scheme must accept what it produced.
 *
 * On its own this proves only internal consistency — see PublishedVectorsTest for the
 * conformance half. Its real value is as a regression net: it is what fails the moment
 * someone changes a canonical string on one side and not the other, which is the failure
 * mode that splitting signing and verification into separate packages invites.
 */
dataset('signing schemes', [
    'github' => [fn () => new GithubScheme],
    'stripe' => [fn () => new StripeScheme],
    'slack' => [fn () => new SlackScheme],
    'shopify' => [fn () => new ShopifyScheme],
    'standard-webhooks' => [fn () => new StandardWebhooksScheme],
    'twilio' => [fn () => new TwilioScheme],
    'cbox' => [fn () => new CboxScheme],
    'generic hmac' => [fn () => new HmacScheme(
        name: 'acme',
        signatureHeader: 'X-Acme-Signature',
        template: '{timestamp}.{body}',
        digest: Digest::Sha512,
        encoding: Encoding::Base64,
        prefix: 'sha512=',
        timestampHeader: 'X-Acme-Timestamp',
    )],
]);

it('accepts a message it signed itself', function (Closure $make) {
    /** @var SignsWebhooks&SignatureScheme $scheme */
    $scheme = $make();
    $now = 1_700_000_000;
    $secret = new Secret('shhh-this-is-the-secret', 'primary');

    // Twilio signs the URL and its parameters rather than the body, so the message has to
    // carry both for the round trip to mean anything.
    $message = WebhookMessage::make(
        body: '{"event":"invoice.paid","amount":4200}',
        url: 'https://example.test/webhooks/incoming?tenant=7',
        formParameters: ['From' => '+4512345678', 'Body' => 'hello'],
    );

    $signed = $message->withHeaders($scheme->sign($message, $secret, $now)->all());
    $verified = $scheme->verify($signed, SecretSet::of($secret), new VerificationContext($now));

    expect($verified->scheme)->toBe($scheme->name())
        ->and($verified->body)->toBe($message->body)
        ->and($verified->secretId)->toBe('primary')
        ->and($verified->signature)->not->toBeNull();
})->with('signing schemes');

it('refuses the same message under a different secret', function (Closure $make) {
    /** @var SignsWebhooks&SignatureScheme $scheme */
    $scheme = $make();
    $now = 1_700_000_000;

    $message = WebhookMessage::make(
        body: '{"event":"invoice.paid"}',
        url: 'https://example.test/webhooks/incoming',
        formParameters: ['From' => '+4512345678'],
    );

    $signed = $message->withHeaders($scheme->sign($message, new Secret('the-real-secret'), $now)->all());

    expect(fn () => $scheme->verify($signed, SecretSet::of('a-different-secret'), new VerificationContext($now)))
        ->toThrow(SignatureVerificationFailed::class);
})->with('signing schemes');

it('refuses a body altered after signing', function (Closure $make) {
    /** @var SignsWebhooks&SignatureScheme $scheme */
    $scheme = $make();
    $now = 1_700_000_000;
    $secret = new Secret('shhh-this-is-the-secret');

    $message = WebhookMessage::make(
        body: '{"amount":100}',
        url: 'https://example.test/webhooks/incoming',
        formParameters: ['Amount' => '100'],
    );

    $headers = $scheme->sign($message, $secret, $now)->all();

    // The attacker's edit: same signature, larger amount.
    $tampered = new WebhookMessage(
        body: '{"amount":100000}',
        headers: $message->withHeaders($headers)->headers,
        url: $message->url,
        formParameters: ['Amount' => '100000'],
    );

    expect(fn () => $scheme->verify($tampered, SecretSet::of($secret), new VerificationContext($now)))
        ->toThrow(SignatureVerificationFailed::class);
})->with('signing schemes');
