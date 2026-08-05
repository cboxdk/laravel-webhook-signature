<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Enums;

/**
 * How a MAC is rendered on the wire. Providers split roughly evenly between lowercase
 * hex (GitHub, Stripe, Slack) and standard base64 (Shopify, Twilio, Standard Webhooks),
 * so the encoding is part of a scheme's definition rather than a global assumption.
 */
enum Encoding: string
{
    case Hex = 'hex';
    case Base64 = 'base64';

    /** Render a raw MAC for the wire. */
    public function encode(string $raw): string
    {
        return match ($this) {
            self::Hex => bin2hex($raw),
            self::Base64 => base64_encode($raw),
        };
    }

    /**
     * Whether a candidate string is even shaped like this encoding at the expected
     * length. Used to reject obvious garbage before doing any HMAC work — never as a
     * substitute for the constant-time comparison itself.
     */
    public function isWellFormed(string $value, Digest $digest): bool
    {
        return match ($this) {
            self::Hex => strlen($value) === $digest->rawLength() * 2 && ctype_xdigit($value),
            self::Base64 => $value !== '' && base64_decode($value, true) !== false,
        };
    }
}
