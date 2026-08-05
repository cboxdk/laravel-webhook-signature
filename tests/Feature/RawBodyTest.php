<?php

declare(strict_types=1);

use Cbox\WebhookSignature\Enums\Digest;
use Cbox\WebhookSignature\Enums\Encoding;
use Cbox\WebhookSignature\Schemes\GithubScheme;
use Cbox\WebhookSignature\Support\ConfigArray;
use Cbox\WebhookSignature\Support\Hmac;
use Cbox\WebhookSignature\ValueObjects\Headers;
use Cbox\WebhookSignature\ValueObjects\SecretSet;
use Cbox\WebhookSignature\ValueObjects\VerificationContext;
use Cbox\WebhookSignature\ValueObjects\VerifiedWebhook;
use Cbox\WebhookSignature\ValueObjects\WebhookMessage;
use Illuminate\Http\Request;

/**
 * The raw body, which is where most broken webhook integrations actually break.
 *
 * A MAC is computed over bytes. Decode the JSON and re-encode it — which is what happens
 * if you sign `$request->all()` rather than `$request->getContent()` — and the key order,
 * unicode escaping and whitespace all change, so the signature never matches. The symptom
 * is "signature verification fails for every delivery" with nothing in the code looking
 * wrong.
 */
it('verifies bytes, not a re-encoded payload', function () {
    // Deliberately awkward: non-canonical spacing, a non-ASCII value, and keys in an order
    // json_encode would not reproduce.
    $body = '{"z":1,  "a":"æøå","nested":{"b":2}}';
    $secret = 'the-secret';

    $request = Request::create('/webhooks/github', 'POST', [], [], [], [
        'CONTENT_TYPE' => 'application/json',
        'HTTP_X_HUB_SIGNATURE_256' => 'sha256='.Hmac::compute($body, $secret, Digest::Sha256, Encoding::Hex),
    ], $body);

    $message = WebhookMessage::fromRequest($request);

    expect($message->body)->toBe($body)
        // The proof: a re-encode produces different bytes, so anything that verified the
        // re-encoded form would be verifying something the sender never signed.
        ->and(json_encode($request->json()->all()))->not->toBe($body);

    $verified = (new GithubScheme)->verify($message, SecretSet::of($secret), new VerificationContext(now: 1_700_000_000));

    expect($verified->json())->toBe(['z' => 1, 'a' => 'æøå', 'nested' => ['b' => 2]]);
});

it('carries form parameters and the full URL for schemes that sign them', function () {
    $request = Request::create('https://example.test/voice?tenant=7', 'POST', [
        'From' => '+4512345678',
        'Digits' => '1',
    ]);

    $message = WebhookMessage::fromRequest($request);

    expect($message->url)->toBe('https://example.test/voice?tenant=7')
        ->and($message->formParameters)->toBe(['From' => '+4512345678', 'Digits' => '1']);
});

it('preserves header casing on the way out and ignores it on the way in', function () {
    $headers = new Headers(['X-Cbox-Signature' => 't=1,v1=abc']);

    expect($headers->get('x-cbox-signature'))->toBe('t=1,v1=abc')
        ->and($headers->get('X-CBOX-SIGNATURE'))->toBe('t=1,v1=abc')
        ->and(array_keys($headers->all()))->toBe(['X-Cbox-Signature'])
        ->and($headers->get('nope'))->toBeNull()
        ->and($headers->has('nope'))->toBeFalse();
});

it('reads the first header present from a set of aliases', function () {
    $headers = new Headers(['svix-id' => 'msg_1']);

    expect($headers->first('webhook-id', 'svix-id'))->toBe('msg_1')
        ->and($headers->first('webhook-id'))->toBeNull();
});

it('treats an empty or non-object body as having no JSON', function () {
    expect(WebhookMessage::make('')->json())->toBeNull()
        ->and(WebhookMessage::make('not json')->json())->toBeNull()
        ->and(WebhookMessage::make('"a string"')->json())->toBeNull()
        ->and(WebhookMessage::make('{"a":1}')->json())->toBe(['a' => 1]);
});

it('does not present a JSON array as an object', function () {
    // json_decode collapses `[1,2,3]` and `{"a":1}` to the same PHP type. Returning the
    // first as a string-keyed map would type a list as an object, and every downstream
    // lookup would be reading a shape that was never sent.
    expect(WebhookMessage::make('[1,2,3]')->json())->toBeNull()
        ->and((new VerifiedWebhook(scheme: 'github', body: '[1,2,3]'))->json())->toBe([])
        // `[]` and `{}` are genuinely indistinguishable after decoding, and with no keys
        // there is nothing to misread — so the empty map is the honest answer for both.
        ->and(WebhookMessage::make('[]')->json())->toBe([])
        ->and(WebhookMessage::make('{}')->json())->toBe([]);
});

it('drops configuration entries it cannot honour, rather than guessing at them', function () {
    // Dropping is safe because everything downstream is deny-by-default: a discarded
    // endpoint is an unknown endpoint, which throws rather than verifying loosely.
    expect(ConfigArray::mapOfMaps(['ok' => ['scheme' => 'github'], 7 => ['scheme' => 'x'], 'bad' => 'not-an-array']))
        ->toBe(['ok' => ['scheme' => 'github']])
        ->and(ConfigArray::map('not an array'))->toBe([])
        ->and(ConfigArray::map(['a' => 1, 3 => 2]))->toBe(['a' => 1]);
});
