<?php

declare(strict_types=1);

use Cbox\WebhookSignature\Contracts\SchemeRegistry;
use Cbox\WebhookSignature\Contracts\Webhooks;
use Cbox\WebhookSignature\Exceptions\ConfigurationError;
use Cbox\WebhookSignature\Schemes\HmacScheme;
use Cbox\WebhookSignature\ValueObjects\SecretSet;
use Cbox\WebhookSignature\ValueObjects\WebhookMessage;

/**
 * Deny-by-default at the configuration layer.
 *
 * The theme: anything the package cannot honour exactly is refused loudly. A silently
 * ignored key is a security bug, not a convenience — an operator who misspells `digest`
 * and gets the default believes they configured something they did not.
 */
it('ships the expected drivers', function () {
    expect(app(SchemeRegistry::class)->names())->toBe([
        'cbox', 'github', 'mailgun', 'postal', 'shopify', 'slack', 'standard-webhooks', 'stripe', 'twilio',
    ]);
});

it('refuses an unknown scheme instead of falling back to a default', function () {
    expect(fn () => app(Webhooks::class)->scheme('not-a-provider'))
        ->toThrow(ConfigurationError::class, 'Unknown webhook signature scheme [not-a-provider]');
});

it('refuses an unknown endpoint and names the ones that exist', function () {
    $this->fakeWebhookEndpoint('github', 'github', 'x');

    expect(fn () => app(Webhooks::class)->verify('typo', WebhookMessage::make('{}')))
        ->toThrow(ConfigurationError::class, 'Configured endpoints: github.');
});

it('refuses an endpoint that names no scheme', function () {
    config()->set('webhook-signature.endpoints', ['broken' => ['secrets' => 'x']]);

    expect(fn () => app(Webhooks::class)->verify('broken', WebhookMessage::make('{}')))
        ->toThrow(ConfigurationError::class, 'does not name a scheme');
});

it('refuses to sign with a verify-only scheme', function () {
    $this->fakeWebhookEndpoint('mailgun', 'mailgun', 'key');

    expect(fn () => app(Webhooks::class)->sign('mailgun', '{}'))
        ->toThrow(ConfigurationError::class, 'verify-only');
});

it('builds a custom scheme from configuration', function () {
    config()->set('webhook-signature.schemes', [
        'acme' => [
            'header' => 'X-Acme-Signature',
            'prefix' => 'sha512=',
            'payload' => '{timestamp}.{body}',
            'digest' => 'sha512',
            'encoding' => 'base64',
            'timestamp_header' => 'X-Acme-Timestamp',
            'tolerance' => 120,
        ],
    ]);
    app()->forgetInstance(SchemeRegistry::class);
    app()->forgetInstance(Webhooks::class);

    $this->fakeWebhookEndpoint('acme', 'acme', 'the-secret');
    $this->freezeWebhookClock(1_700_000_000);

    $body = '{"event":"ping"}';
    $signed = WebhookMessage::make($body, $this->webhookHeaders('acme', $body));

    $verified = app(Webhooks::class)->verify('acme', $signed);

    expect($verified->scheme)->toBe('acme')
        ->and($verified->timestamp)->toBe(1_700_000_000)
        ->and(app(Webhooks::class)->scheme('acme')->defaultTolerance())->toBe(120);
});

it('rejects a custom scheme definition it cannot honour exactly', function (array $definition, string $problem) {
    expect(fn () => HmacScheme::fromConfig('broken', $definition))
        ->toThrow(ConfigurationError::class, $problem);
})->with([
    'no header' => [['payload' => '{body}'], 'a non-empty "header" is required'],
    'payload without body' => [['header' => 'X-Sig', 'payload' => '{timestamp}'], 'must be a template containing {body}'],
    'unknown digest' => [['header' => 'X-Sig', 'digest' => 'md5'], '"digest" must be one of'],
    'unknown encoding' => [['header' => 'X-Sig', 'encoding' => 'base32'], '"encoding" must be one of'],
    'timestamp with nowhere to read it' => [
        ['header' => 'X-Sig', 'payload' => '{timestamp}.{body}'],
        '"timestamp_header" must say where to read it',
    ],
    'id with nowhere to read it' => [
        ['header' => 'X-Sig', 'payload' => '{id}.{body}'],
        '"id_header" must say where to read it',
    ],
    'non-integer tolerance' => [['header' => 'X-Sig', 'tolerance' => 'five minutes'], '"tolerance" must be an integer'],
]);

it('reports no window for a custom scheme that binds no timestamp', function () {
    // Whatever the operator wrote for "tolerance": with no timestamp in the signed bytes
    // there is nothing to check it against, and advertising a window would be a lie.
    $scheme = HmacScheme::fromConfig('acme', ['header' => 'X-Sig', 'payload' => '{body}', 'tolerance' => 60]);

    expect($scheme->defaultTolerance())->toBeNull();
});

it('reads secrets in every shape an operator might write', function (mixed $config, int $count) {
    expect(SecretSet::fromConfig($config))->toHaveCount($count);
})->with([
    'a single string' => ['one-secret', 1],
    'a list' => [['a', 'b'], 2],
    'a labelled map' => [['new' => 'a', 'old' => 'b'], 2],
    'empties dropped' => [['a', '', null], 1],
    'an empty string' => ['', 0],
    'nonsense' => [42, 0],
    'null' => [null, 0],
]);

it('signs with the first secret, so outbound traffic leads a rotation', function () {
    $this->fakeWebhookEndpoint('out', 'cbox', ['new' => 'the-new-secret', 'old' => 'the-old-secret']);
    $this->freezeWebhookClock(1_700_000_000);

    $headers = app(Webhooks::class)->sign('out', '{"event":"ping"}');
    $verified = app(Webhooks::class)->verify('out', WebhookMessage::make('{"event":"ping"}', $headers->all()));

    expect($verified->secretId)->toBe('new');
});
