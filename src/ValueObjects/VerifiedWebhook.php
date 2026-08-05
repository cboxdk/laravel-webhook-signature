<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\ValueObjects;

use Illuminate\Http\Request;

/**
 * Proof that a delivery was authentic, and the only way a verification succeeds.
 *
 * The type is the guarantee: a verifier either returns one of these or throws. There is
 * no boolean to ignore and no partially-trusted state, so a caller cannot accidentally
 * act on a payload that was never proven.
 */
readonly class VerifiedWebhook
{
    /**
     * @param  string|null  $signature  the signature that verified, as presented on the wire
     * @param  string|null  $eventId  the provider's own delivery id, when it sends one
     * @param  string|null  $secretId  the label of the secret that verified — the signal that tells you a rotation has landed
     */
    public function __construct(
        public string $scheme,
        public string $body,
        public ?int $timestamp = null,
        public ?string $signature = null,
        public ?string $eventId = null,
        public ?string $secretId = null,
    ) {}

    /**
     * A stable key for single-use enforcement.
     *
     * The provider's event id when there is one, since that is what stays constant across
     * the provider's own retries of the same event. Otherwise a digest of the signature
     * itself, which is unique per delivery for any scheme that binds a timestamp, and is
     * hashed rather than stored raw so the guard's store never holds signature material.
     */
    public function replayKey(): string
    {
        if ($this->eventId !== null && $this->eventId !== '') {
            return $this->scheme.':id:'.$this->eventId;
        }

        return $this->scheme.':sig:'.hash('sha256', (string) $this->signature);
    }

    /**
     * The verified payload as an array. Safe to decode here precisely because the bytes
     * have already been proven authentic — decoding first and verifying later is the
     * ordering that gets people breached.
     *
     * @return array<string, mixed>
     */
    public function json(): array
    {
        $decoded = json_decode($this->body, true);

        if (! is_array($decoded)) {
            return [];
        }

        /** @var array<string, mixed> $decoded */
        return $decoded;
    }

    /**
     * The idempotency key for this delivery: the provider's own event id when it sends
     * one, otherwise null. Providers retry aggressively, so acting on this rather than
     * on arrival is what keeps a retried delivery from being processed twice.
     */
    public function idempotencyKey(): ?string
    {
        return $this->eventId;
    }

    /** The request attribute the middleware stashes the result under. */
    public const string REQUEST_ATTRIBUTE = 'cbox_verified_webhook';

    /**
     * Pull the verified result out of a request inside a controller, after the
     * middleware has run. Returns null when the route was not verified — which a
     * controller should treat as a hard error, not as "unsigned but fine".
     */
    public static function fromRequest(Request $request): ?self
    {
        $verified = $request->attributes->get(self::REQUEST_ATTRIBUTE);

        return $verified instanceof self ? $verified : null;
    }
}
