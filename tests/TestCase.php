<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Tests;

use Cbox\WebhookSignature\Testing\InteractsWithWebhookSignatures;
use Cbox\WebhookSignature\WebhookSignatureServiceProvider;
use Orchestra\Testbench\TestCase as Orchestra;

/**
 * The package's own suite composes the same testing trait the package ships, so a helper
 * that is awkward here is awkward for adopters too — and gets fixed rather than worked
 * around.
 */
abstract class TestCase extends Orchestra
{
    use InteractsWithWebhookSignatures;

    /**
     * @return array<int, class-string>
     */
    protected function getPackageProviders($app): array
    {
        return [WebhookSignatureServiceProvider::class];
    }
}
