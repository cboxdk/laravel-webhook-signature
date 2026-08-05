<?php

declare(strict_types=1);

use Cbox\WebhookSignature\ValueObjects\Endpoint;
use Cbox\WebhookSignature\ValueObjects\Secret;
use Cbox\WebhookSignature\ValueObjects\SecretSet;

/**
 * A secret does not leak by being deliberately printed. It leaks by being *incidentally*
 * included — an endpoint object reaching a structured log line, a value object closed over
 * by a queued job, a debug dump forwarded to an error tracker.
 *
 * Each of those reaches the object through a different mechanism, so each needs its own
 * check. An earlier version of this suite tested only `(string)` and `print_r` and passed,
 * while `json_encode()` returned the secret verbatim — which is exactly the path a JSON log
 * formatter takes.
 */
const LEAKED = 'SUPER-SECRET-VALUE';

it('redacts the secret from every representation that can be intercepted', function (Closure $render) {
    expect($render(new Secret(LEAKED, 'live')))->not->toContain(LEAKED);
})->with([
    'string cast' => [fn (Secret $s): string => (string) $s],
    'string interpolation' => [fn (Secret $s): string => "secret is {$s}"],
    'print_r' => [fn (Secret $s): string => print_r($s, true)],
    'var_dump' => [fn (Secret $s): string => (function () use ($s): string {
        ob_start();
        var_dump($s);

        return (string) ob_get_clean();
    })()],
    'json_encode' => [fn (Secret $s): string => (string) json_encode($s)],
    'json_encode of the set' => [fn (Secret $s): string => (string) json_encode(SecretSet::of($s))],
    'json_encode of the endpoint' => [fn (Secret $s): string => (string) json_encode(
        Endpoint::fromConfig('e', ['scheme' => 'cbox', 'secrets' => ['live' => LEAKED]])
    )],
    'json_encode nested in a log context' => [fn (Secret $s): string => (string) json_encode(
        ['message' => 'verifying', 'context' => ['secret' => $s]]
    )],
]);

it('keeps the label, so a redacted dump is still useful during a rotation', function () {
    expect(json_decode((string) json_encode(new Secret(LEAKED, 'rotated-2026-08')), true))
        ->toBe(['id' => 'rotated-2026-08', 'value' => '[redacted]']);
});

it('refuses to be serialized rather than handing back a broken copy', function () {
    // Serializing a redacted copy would produce a Secret that looks usable and silently
    // verifies nothing — a storage mistake becoming a mysterious outage later. Throwing
    // puts the error on the line that made it.
    expect(fn () => serialize(new Secret(LEAKED)))
        ->toThrow(LogicException::class, 'must not be serialized');

    expect(fn () => serialize(Endpoint::fromConfig('e', ['scheme' => 'cbox', 'secrets' => LEAKED])))
        ->toThrow(LogicException::class);
});

it('does not pretend to cover var_export', function () {
    // var_export reads properties directly and no magic method can intercept it. It is
    // used by config:cache, which operates on the raw config array of strings rather than
    // on these objects — so it does not arise in practice. Asserting the real behaviour
    // here keeps the documented limitation honest rather than aspirational.
    expect(var_export(new Secret(LEAKED), true))->toContain(LEAKED);
});
