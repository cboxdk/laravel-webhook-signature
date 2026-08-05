<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature\Tests\Fixtures;

use Cbox\WebhookSignature\Testing\InteractsWithWebhookSignatures;
use Orchestra\Testbench\TestCase;

/**
 * A composition site for the shipped testing trait, inside the static-analysis paths.
 *
 * The trait declares `@phpstan-require-extends`, and that constraint is only checked
 * where the trait is actually used. Without a fixture in the analysed paths, the helpers
 * an adopter relies on would be the one part of the package nothing type-checks.
 */
class TraitCompositionFixture extends TestCase
{
    use InteractsWithWebhookSignatures;

    public function exercise(): string
    {
        $this->fakeWebhookEndpoint('fixture', 'cbox', 'secret');
        $this->freezeWebhookClock(1_700_000_000);
        $this->trackWebhookReplays();

        $headers = $this->webhookHeaders('fixture', '{"event":"ping"}');

        return implode(', ', array_keys($headers));
    }
}
