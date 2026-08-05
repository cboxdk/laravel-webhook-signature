<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Enums;

/**
 * Why a delivery was refused. The distinction matters in production: "no secret
 * configured" is an operator error you want paged on, "stale timestamp" is usually a
 * clock-skew or retry-storm problem, and "signature mismatch" is the one that might be
 * an attack. A single opaque "invalid signature" hides all three.
 *
 * These are safe to log. None of them reveal the secret, the expected MAC, or which of
 * several configured secrets was tried.
 */
enum FailureReason: string
{
    case NoSecretConfigured = 'no_secret_configured';
    case MissingSignature = 'missing_signature';
    case MalformedSignature = 'malformed_signature';
    case UnsupportedVersion = 'unsupported_version';
    case MissingTimestamp = 'missing_timestamp';
    case MalformedTimestamp = 'malformed_timestamp';
    case StaleTimestamp = 'stale_timestamp';
    case FutureTimestamp = 'future_timestamp';
    case SignatureMismatch = 'signature_mismatch';
    case Replayed = 'replayed';
    case MalformedBody = 'malformed_body';
    case MissingUrl = 'missing_url';

    /** A short operator-facing explanation. Never contains secret-derived material. */
    public function message(): string
    {
        return match ($this) {
            self::NoSecretConfigured => 'No signing secret is configured for this endpoint.',
            self::MissingSignature => 'The request carried no signature header.',
            self::MalformedSignature => 'The signature header could not be parsed.',
            self::UnsupportedVersion => 'The signature uses a version this scheme does not implement.',
            self::MissingTimestamp => 'The request carried no timestamp.',
            self::MalformedTimestamp => 'The timestamp was not a unix timestamp.',
            self::StaleTimestamp => 'The timestamp is older than the tolerance window.',
            self::FutureTimestamp => 'The timestamp is further in the future than the tolerance window allows.',
            self::SignatureMismatch => 'The signature did not match any configured secret.',
            self::Replayed => 'This delivery has already been processed.',
            self::MalformedBody => 'The body was not in the shape this scheme requires.',
            self::MissingUrl => 'This scheme signs the request URL, which was not supplied.',
        };
    }

    /**
     * Whether the failure points at our own configuration rather than at the request.
     * Useful for routing alerts: a misconfigured endpoint refuses every genuine
     * delivery, which is an outage, not an attack.
     */
    public function isConfigurationFault(): bool
    {
        return $this === self::NoSecretConfigured;
    }
}
