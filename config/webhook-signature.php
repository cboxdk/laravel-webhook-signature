<?php

declare(strict_types=1);

return [

    /*
    |--------------------------------------------------------------------------
    | Endpoints
    |--------------------------------------------------------------------------
    |
    | Each entry names a receiving endpoint and binds it to a scheme and the secrets
    | currently valid for it. Route middleware and the testing helpers refer to these
    | names, so a secret never has to appear in application code.
    |
    | "secrets" accepts a single string, a list, or a label => secret map. It is a list
    | because a webhook secret cannot be rotated atomically: the sender and the receiver
    | deploy separately, so there is always a window where both are in flight. Keep both
    | configured, put the NEW one first (it is what outbound signing uses), and remove the
    | old one once VerifiedWebhook::$secretId shows the sender has moved.
    |
    |   'github' => [
    |       'scheme'  => 'github',
    |       'secrets' => [
    |           'rotated-2026-08' => env('GITHUB_WEBHOOK_SECRET'),
    |           'legacy'          => env('GITHUB_WEBHOOK_SECRET_OLD'),
    |       ],
    |   ],
    |
    | Optional per-endpoint keys:
    |   'tolerance' => 60      seconds of clock skew allowed; null disables the window.
    |                          Omit it to inherit the scheme's own default.
    |   'replay'    => false   opt this endpoint out of single-use enforcement.
    |
    */

    'endpoints' => [
        //
    ],

    /*
    |--------------------------------------------------------------------------
    | Custom schemes
    |--------------------------------------------------------------------------
    |
    | Integrate a provider this package does not ship a driver for, without writing one.
    | Each entry is built by the generic HMAC driver and registered under its key.
    |
    |   'acme' => [
    |       'header'           => 'X-Acme-Signature',
    |       'prefix'           => 'sha256=',        // literal prefix on the wire
    |       'payload'          => '{timestamp}.{body}',
    |       'digest'           => 'sha256',         // sha1 | sha256 | sha512
    |       'encoding'         => 'hex',            // hex | base64
    |       'timestamp_header' => 'X-Acme-Timestamp',
    |       'tolerance'        => 300,
    |   ],
    |
    | A definition it cannot honour exactly is rejected at boot rather than silently
    | defaulted — a misspelled key that quietly falls back to SHA-256 would look like a
    | working configuration while verifying something other than what you specified.
    |
    */

    'schemes' => [
        //
    ],

    /*
    |--------------------------------------------------------------------------
    | Replay protection
    |--------------------------------------------------------------------------
    |
    | A tolerance window shrinks the useful life of a captured delivery; it does not
    | remove it. Inside the window, a replayed request is still a valid request. Closing
    | that gap needs memory of what has already been processed, which is what this does:
    | each verified delivery is recorded by its event id (or, absent one, a digest of its
    | signature) and a second arrival is refused.
    |
    | Off by default, because it is only correct against a store shared by every node. On
    | "array" or "file" each node remembers only its own traffic, so a replay just has to
    | land elsewhere — a control that reports success and enforces nothing. Set "store" to
    | Redis, Memcached, or a shared database store before enabling this.
    |
    | Note that this is not a substitute for your own idempotency. It refuses a duplicate
    | delivery; it cannot tell you whether the work the first one triggered finished.
    |
    */

    'replay' => [
        'enabled' => env('WEBHOOK_SIGNATURE_REPLAY', false),
        'store' => env('WEBHOOK_SIGNATURE_REPLAY_STORE'),
        'ttl' => 3600,
    ],

];
