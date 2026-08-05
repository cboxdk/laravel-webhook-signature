<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Support;

use Cbox\WebhookSignature\Enums\Digest;
use Cbox\WebhookSignature\Enums\Encoding;
use Cbox\WebhookSignature\ValueObjects\Secret;
use Cbox\WebhookSignature\ValueObjects\SecretSet;
use Closure;

/**
 * The only place in this package where a MAC is computed or compared.
 *
 * Both operations delegate to PHP's vetted primitives — `hash_hmac()` and
 * `hash_equals()`. Nothing here is hand-rolled cryptography; the value of concentrating
 * it in one class is that no scheme can accidentally introduce a `===` comparison or
 * pick the algorithm off the wire.
 */
class Hmac
{
    /** Compute a MAC over `$data` and render it for the wire. */
    public static function compute(string $data, string $key, Digest $digest, Encoding $encoding): string
    {
        return $encoding->encode(hash_hmac($digest->algorithm(), $data, $key, true));
    }

    /**
     * Find which configured secret — if any — produces one of the presented signatures.
     *
     * Two properties matter here.
     *
     * Every comparison uses `hash_equals`, which does not short-circuit on the first
     * differing byte. A `===` comparison leaks the length of the matching prefix through
     * timing, and a patient attacker can walk a forged MAC out of that one byte at a time.
     *
     * The loop itself also runs to completion rather than returning on the first match,
     * so the work done does not depend on *which* secret verified. During a rotation that
     * keeps the old and new secrets indistinguishable from the outside.
     *
     * @param  Closure(Secret): string  $expected  produces the expected signature for one secret
     * @param  list<string>  $presented  every signature offered by the caller (Stripe sends several during rotation)
     */
    public static function match(SecretSet $secrets, Closure $expected, array $presented): ?Secret
    {
        $matched = null;

        foreach ($secrets as $secret) {
            $candidate = $expected($secret);

            foreach ($presented as $signature) {
                if (hash_equals($candidate, $signature) && $matched === null) {
                    $matched = $secret;
                }
            }
        }

        return $matched;
    }
}
