# Contributing

## Security issues do not belong here

If you have found a vulnerability, **do not open an issue or a pull request**. Use
[private vulnerability reporting](https://github.com/cboxdk/laravel-webhook-signature/security/advisories/new)
instead. See [SECURITY.md](SECURITY.md) for what is and is not in scope.

## The most valuable contribution

**A captured signature from a real delivery.**

Every bundled scheme is tested against a signature produced by an implementation other
than this one — because a round trip cannot catch a misread specification, since both
halves are wrong in the same way. Where a provider publishes a worked example we use it;
where one does not, we generate a signature with that provider's own SDK and pin it into
the suite.

The gap is the generic `hmac` driver, which has no provider and therefore no foreign
implementation to check against, and any bundled scheme whose provider later changes its
convention. See [docs/security/conformance.md](docs/security/conformance.md) for the
current state.

If you have a genuine delivery from a provider — headers and raw body, with a secret you
are willing to rotate afterwards — a vector contributed to
`tests/Feature/CrossImplementationVectorsTest.php` is worth more than most code.

## Adding a scheme

Read [docs/extension-points/custom-schemes.md](docs/extension-points/custom-schemes.md)
first. Most providers do not need a class: the generic HMAC driver takes the header, the
canonical string, the digest and the encoding as configuration.

A new class earns its place when the canonical string is not expressible as a template
over `{body}`, `{timestamp}` and `{id}` — Twilio's sorted parameters and Mailgun's in-body
signature are the two that qualify.

A scheme must:

- **Deny by default.** Throw for anything not provably authentic; never return a
  partially-trusted result.
- **Compute the MAC through `Support\Hmac`** (or `Support\Rsa` for an asymmetric scheme).
  Never call `hash_hmac` directly and never compare with `===`. An architecture test
  enforces this — the constant-time comparison and the no-early-exit loop over secrets are
  properties of those files, not of yours.
- **Report an honest `defaultTolerance()`.** Return null if the provider binds no
  timestamp. Claiming a window that cannot be enforced is worse than having none.
- **Surface an event id** when the provider sends one; it is what makes single-use
  enforcement possible.

## Before you open a pull request

```bash
composer qa
```

That runs Pint, PHPStan at level max, the test suite, the license check and a security
audit. All of it has to be green, and CI runs the same across PHP 8.4/8.5 and both
supported Laravel majors.

House rules that will come up in review:

- **No `@phpstan-ignore`, no baseline, no inline `@var` to override inference.** Fix the
  cause. Where a boundary genuinely returns `mixed` — configuration, `json_decode` — narrow
  it for real, as `Support\ConfigArray` and `Support\Json` do.
- **No `final` on classes.** Consumers must be able to decorate and subclass.
- **Typed value objects, not array shapes**, except at true serialization boundaries.
- **Documentation stays honest.** If something is not tested against a real vector, say so
  rather than letting a table imply otherwise.

## Commits

Conventional-commit subjects (`feat(scheme): …`, `fix(security): …`), with a body
explaining the reasoning when the change is security- or architecture-relevant. One
coherent change per commit.

## What this package will not grow into

It verifies signatures. It ships no migrations, no models, no queued jobs and no delivery
storage — those are decisions an adopting application has already made, and a library that
made them again would be something to work around. Proposals to add them will be declined,
kindly.
