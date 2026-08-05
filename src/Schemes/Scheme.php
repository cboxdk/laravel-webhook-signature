<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Schemes;

use Cbox\WebhookSignature\Enums\Digest;
use Cbox\WebhookSignature\Enums\Encoding;
use Cbox\WebhookSignature\Enums\FailureReason;
use Cbox\WebhookSignature\Exceptions\SignatureVerificationFailed;
use Cbox\WebhookSignature\ValueObjects\SecretSet;
use Cbox\WebhookSignature\ValueObjects\WebhookMessage;

/**
 * Shared refusals for every scheme.
 *
 * Only the checks that must behave identically everywhere live here — an absent secret,
 * an absent header, a signature that is not even shaped like the expected encoding. Each
 * provider's actual convention stays in its own class, where it can be read against that
 * provider's documentation without chasing an inheritance chain.
 */
abstract class Scheme
{
    /**
     * An endpoint with no secret refuses everything. The alternative — treating an empty
     * secret as "verification off" — turns a deployment mistake (an unset environment
     * variable) into an open endpoint, which is the worst possible default.
     *
     * @throws SignatureVerificationFailed
     */
    protected function requireSecrets(SecretSet $secrets): void
    {
        if ($secrets->isEmpty()) {
            throw SignatureVerificationFailed::because(FailureReason::NoSecretConfigured, $this->name());
        }
    }

    /**
     * @throws SignatureVerificationFailed
     */
    protected function requireHeader(WebhookMessage $message, string ...$names): string
    {
        $value = $message->headers->first(...$names);

        if ($value === null || $value === '') {
            throw SignatureVerificationFailed::because(FailureReason::MissingSignature, $this->name());
        }

        return $value;
    }

    /**
     * Reject a signature that cannot possibly be valid before doing HMAC work. This is a
     * shape check, never a substitute for the constant-time comparison — it only saves
     * effort on obvious garbage and produces a more useful failure reason than a generic
     * mismatch.
     *
     * @throws SignatureVerificationFailed
     */
    protected function requireWellFormed(string $signature, Encoding $encoding, Digest $digest): string
    {
        if (! $encoding->isWellFormed($signature, $digest)) {
            throw SignatureVerificationFailed::because(FailureReason::MalformedSignature, $this->name());
        }

        return $signature;
    }

    /**
     * @throws SignatureVerificationFailed
     */
    protected function refuse(FailureReason $reason): never
    {
        throw SignatureVerificationFailed::because($reason, $this->name());
    }

    abstract public function name(): string;
}
