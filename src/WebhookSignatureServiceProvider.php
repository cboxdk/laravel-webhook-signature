<?php

declare(strict_types=1);

namespace Cbox\WebhookSignature;

use Cbox\WebhookSignature\Clock\SystemClock;
use Cbox\WebhookSignature\Console\SignWebhookCommand;
use Cbox\WebhookSignature\Console\VerifyWebhookCommand;
use Cbox\WebhookSignature\Contracts\Clock;
use Cbox\WebhookSignature\Contracts\ReplayGuard;
use Cbox\WebhookSignature\Contracts\SchemeRegistry;
use Cbox\WebhookSignature\Contracts\SignatureScheme;
use Cbox\WebhookSignature\Contracts\Webhooks;
use Cbox\WebhookSignature\Http\SignRequestMiddleware;
use Cbox\WebhookSignature\Http\VerifyWebhookSignature;
use Cbox\WebhookSignature\Registry\DefaultSchemeRegistry;
use Cbox\WebhookSignature\Replay\CacheReplayGuard;
use Cbox\WebhookSignature\Replay\NullReplayGuard;
use Cbox\WebhookSignature\Schemes\CboxScheme;
use Cbox\WebhookSignature\Schemes\GithubScheme;
use Cbox\WebhookSignature\Schemes\HmacScheme;
use Cbox\WebhookSignature\Schemes\MailgunScheme;
use Cbox\WebhookSignature\Schemes\PostalScheme;
use Cbox\WebhookSignature\Schemes\ShopifyScheme;
use Cbox\WebhookSignature\Schemes\SlackScheme;
use Cbox\WebhookSignature\Schemes\StandardWebhooksScheme;
use Cbox\WebhookSignature\Schemes\StripeScheme;
use Cbox\WebhookSignature\Schemes\TwilioScheme;
use Cbox\WebhookSignature\Support\ConfigArray;
use Illuminate\Container\Container;
use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Http\Client\PendingRequest;
use Illuminate\Routing\Router;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\ServiceProvider;

/**
 * Wires the package: the bundled schemes, any declared in config, and the manager that
 * binds them to endpoints.
 *
 * Nothing here publishes a migration or touches the queue. The package verifies
 * signatures; storing deliveries and processing them are the host's decisions, and a
 * library that made them for you would be harder to fit into an application that already
 * has its own.
 */
class WebhookSignatureServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/webhook-signature.php', 'webhook-signature');

        $this->app->singleton(Clock::class, SystemClock::class);

        $this->app->singleton(ReplayGuard::class, function (Application $app): ReplayGuard {
            $config = $app->make(Config::class);

            if ($config->get('webhook-signature.replay.enabled', false) !== true) {
                return new NullReplayGuard;
            }

            $store = $config->get('webhook-signature.replay.store');

            return new CacheReplayGuard(
                $app->make(CacheFactory::class),
                is_string($store) && $store !== '' ? $store : null,
            );
        });

        $this->app->singleton(SchemeRegistry::class, function (Application $app): SchemeRegistry {
            $registry = new DefaultSchemeRegistry($this->bundledSchemes());

            foreach ($this->configuredSchemes($app->make(Config::class)) as $scheme) {
                $registry->register($scheme);
            }

            return $registry;
        });

        $this->app->singleton(Webhooks::class, fn (Application $app): Webhooks => new WebhookSignatureManager(
            $app->make(SchemeRegistry::class),
            $app->make(Clock::class),
            $app->make(ReplayGuard::class),
            $app->make(Config::class),
            $app->make(Dispatcher::class),
        ));
    }

    public function boot(): void
    {
        $this->publishes(
            [__DIR__.'/../config/webhook-signature.php' => $this->app->configPath('webhook-signature.php')],
            'webhook-signature-config',
        );

        $this->app->make(Router::class)->aliasMiddleware('webhook.signature', VerifyWebhookSignature::class);

        $this->registerHttpMacro();

        if ($this->app->runningInConsole()) {
            $this->commands([SignWebhookCommand::class, VerifyWebhookCommand::class]);
        }
    }

    /**
     * `Http::webhookSignature()` returns a client that signs whatever it finally sends:
     *
     *     Http::webhookSignature('outbound')->post($subscriber->url, $payload);
     *
     * The signature is applied at send time by {@see SignRequestMiddleware}, so the bytes
     * that are signed are by construction the bytes that are sent. Signing at the call site
     * instead would mean holding the encoded body in a variable and handing it to both the
     * signer and the client, where the two can silently diverge.
     *
     * Guarded by hasMacro so a host that defined its own method of this name keeps it.
     */
    private function registerHttpMacro(): void
    {
        if (Http::hasMacro('webhookSignature')) {
            return;
        }

        Http::macro('webhookSignature', function (string $endpoint, ?int $timestamp = null): PendingRequest {
            // Resolved from the active container at call time rather than captured, so the
            // macro survives a container rebuild between tests.
            $webhooks = Container::getInstance()->make(Webhooks::class);

            return $this->withMiddleware(new SignRequestMiddleware($webhooks, $endpoint, $timestamp));
        });
    }

    /**
     * The drivers that ship with the package.
     *
     * @return list<SignatureScheme>
     */
    private function bundledSchemes(): array
    {
        return [
            new GithubScheme,
            new StripeScheme,
            new SlackScheme,
            new ShopifyScheme,
            new StandardWebhooksScheme,
            new TwilioScheme,
            new MailgunScheme,
            new PostalScheme,
            new CboxScheme,
        ];
    }

    /**
     * Schemes an operator declared in config, built by the generic HMAC driver.
     *
     * Registered after the bundled ones, so a host can also correct a shipped scheme in
     * place if a provider changes its convention mid-release-cycle.
     *
     * @return list<SignatureScheme>
     */
    private function configuredSchemes(Config $config): array
    {
        $schemes = [];

        foreach (ConfigArray::mapOfMaps($config->get('webhook-signature.schemes', [])) as $name => $definition) {
            $schemes[] = HmacScheme::fromConfig($name, $definition);
        }

        return $schemes;
    }
}
