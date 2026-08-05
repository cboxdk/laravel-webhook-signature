<?php

declare(strict_types=1);

/**
 * The package's own rules, enforced by the suite rather than by review.
 *
 * Several of these are the properties the security documentation claims. A claim that
 * only a human reviewer enforces is a claim that survives exactly as long as everyone
 * remembers it — so the ones that matter are asserted here, where forgetting fails the
 * build instead of quietly weakening the package.
 */
arch('cryptography happens in one place')
    ->expect(['hash_hmac', 'hash_equals'])
    ->toOnlyBeUsedIn('Cbox\WebhookSignature\Support\Hmac');

arch('asymmetric verification happens in one place')
    ->expect(['openssl_verify', 'openssl_pkey_get_public'])
    ->toOnlyBeUsedIn('Cbox\WebhookSignature\Support\Rsa');

arch('no scheme can reach for a naive comparison of raw signatures')
    // The reason the concentration above matters: `===` on a MAC leaks the matching
    // prefix length through timing, and it is the natural thing to write.
    ->expect('Cbox\WebhookSignature\Schemes')
    ->not->toUse(['hash_equals', 'hash_hmac']);

arch('contracts are interfaces and depend on no implementation')
    ->expect('Cbox\WebhookSignature\Contracts')
    ->toBeInterfaces()
    ->not->toUse([
        'Cbox\WebhookSignature\Schemes',
        'Cbox\WebhookSignature\Registry',
        'Cbox\WebhookSignature\Replay',
        'Cbox\WebhookSignature\Clock',
    ]);

arch('value objects are readonly')
    ->expect('Cbox\WebhookSignature\ValueObjects')
    ->toBeReadonly();

arch('enums are enums')
    ->expect('Cbox\WebhookSignature\Enums')
    ->toBeEnums();

arch('nothing is sealed against extension')
    // A library that seals its classes imposes friction on consumers who need to
    // decorate or subclass what it ships. Enums are excluded because PHP makes them
    // final implicitly — there is no keyword to leave off.
    ->expect('Cbox\WebhookSignature')
    ->not->toBeFinal()
    ->ignoring('Cbox\WebhookSignature\Enums');

arch('everything is strictly typed')
    ->expect('Cbox\WebhookSignature')
    ->toUseStrictTypes();

arch('no debugging left behind')
    ->expect(['dd', 'dump', 'var_dump', 'print_r', 'ray', 'exit', 'die'])
    ->not->toBeUsed();

arch('the testing helpers stay out of the runtime path')
    // Fakes and clocks are for a consumer's suite. If runtime code reached for them, the
    // production path would depend on test scaffolding.
    ->expect('Cbox\WebhookSignature\Testing')
    ->toOnlyBeUsedIn('Cbox\WebhookSignature\Testing');

arch('no runtime dependency on the framework beyond what is declared')
    ->expect('Cbox\WebhookSignature')
    ->not->toUse(['Illuminate\Database', 'Illuminate\Queue', 'Illuminate\Bus']);
