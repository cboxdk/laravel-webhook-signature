<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Contracts;

use Cbox\WebhookSignature\Exceptions\SignatureVerificationFailed;
use Cbox\WebhookSignature\ValueObjects\SecretSet;
use Cbox\WebhookSignature\ValueObjects\VerificationContext;
use Cbox\WebhookSignature\ValueObjects\VerifiedWebhook;
use Cbox\WebhookSignature\ValueObjects\WebhookMessage;

/**
 * One provider's signature convention.
 *
 * Everything that differs between providers lives behind this interface: which header
 * carries the signature, what bytes are actually signed, which digest, which encoding,
 * whether a timestamp is bound into the MAC, and where the event id can be found. What
 * does *not* differ — the HMAC itself and the constant-time comparison — is shared, so a
 * new scheme cannot get those wrong.
 *
 * Implementations MUST be deny-by-default: throw for anything not provably authentic.
 * The signature is the only way out, so a caller cannot forget to check a return value.
 */
interface SignatureScheme
{
    /** The name this scheme is registered and configured under. */
    public function name(): string;

    /**
     * Prove the delivery authentic, or refuse.
     *
     * @throws SignatureVerificationFailed
     */
    public function verify(WebhookMessage $message, SecretSet $secrets, VerificationContext $context): VerifiedWebhook;

    /**
     * The window this scheme applies when the host has not configured one. Schemes whose
     * providers bind no timestamp into the MAC return null: there is nothing to check
     * against, and pretending otherwise would imply a replay defence that does not exist.
     */
    public function defaultTolerance(): ?int;
}
