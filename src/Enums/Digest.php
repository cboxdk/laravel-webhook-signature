<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Enums;

/**
 * The hash function backing an HMAC. Deliberately an allow-list: a scheme names the
 * digest its provider actually specifies, so a forged header cannot talk us into a
 * weaker function (the algorithm is never read off the wire).
 *
 * `Sha1` exists only because some providers still specify HMAC-SHA1 on the wire
 * (Twilio). HMAC-SHA1 has no known practical break, but it is not a choice this
 * package makes anywhere it has a say — new schemes use SHA-256.
 */
enum Digest: string
{
    case Sha1 = 'sha1';
    case Sha256 = 'sha256';
    case Sha512 = 'sha512';

    /** The `hash_hmac()` algorithm name. */
    public function algorithm(): string
    {
        return $this->value;
    }

    /** Length in bytes of the raw MAC, used to sanity-check a decoded signature. */
    public function rawLength(): int
    {
        return match ($this) {
            self::Sha1 => 20,
            self::Sha256 => 32,
            self::Sha512 => 64,
        };
    }
}
