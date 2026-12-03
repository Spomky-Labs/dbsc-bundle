# Additive mode

This is where you start. A short, device-bound cookie is issued alongside your existing
session, which stays authoritative. The registration header is emitted at login, the two
endpoints answer, and bindings are recorded. Your firewall keeps authenticating as before, and
unsupported browsers are unaffected. Use it to observe real-world coverage with zero risk before
changing how requests are authenticated.

## Enabling it

Enable DBSC on the firewall that handles login. With `authenticate: false` (the default) it only
wires the registration listeners, no authenticator:

```yaml
# config/packages/security.yaml
security:
    firewalls:
        main:
            device_bound_session:
                checkbox: _device_bound_session
```

## Opting in: the badge and its conditions

Registration mirrors remember-me. To request it, add a `DeviceBoundSessionBadge` to the
passport, the analogue of `RememberMeBadge`. In a custom authenticator, include it in the
passport badges, exactly as you would
[add remember-me support to a custom authenticator](https://symfony.com/doc/current/security/remember_me.html#add-remember-me-support-to-custom-authenticators):

```php
use SpomkyLabs\DbscBundle\Security\DeviceBoundSessionBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Passport;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;

public function authenticate(Request $request): Passport
{
    return new SelfValidatingPassport(
        new UserBadge($userIdentifier),
        [new DeviceBoundSessionBadge()],
    );
}
```

The badge alone is not enough: like remember-me, it must be enabled. The firewall `always` and
`checkbox` options (the analogues of `always_remember_me` and `remember_me_parameter`) control
that. With `always: true` every login registers; otherwise registration happens only when the
request carries the configured checkbox parameter, truthy. Replacing remember-me with DBSC is
therefore a one-badge swap.

### Linking the registration to your backend (optional)

If you need to tie a registration to a value only your backend can vouch for, set an
`authorization` string on the badge. The bundle emits it in the registration header, and the
browser must echo it back, unchanged, in the registration proof, where the bundle verifies it
matches:

```php
$badge = (new DeviceBoundSessionBadge())->setAuthorization($opaqueValue);
```

Most setups do not need this — the registration endpoint already runs authenticated and binds the
current user. See the [protocol page](protocol.md#1-registration-header-at-login) for the wire
detail.

## Access control for the endpoints

The two endpoints have opposite access requirements, so declare them explicitly:

```yaml
# config/packages/security.yaml
security:
    access_control:
        # paths default to /dbsc/<firewall>/...; adjust to your firewall name or configured paths
        - { path: ^/dbsc/main/refresh, roles: PUBLIC_ACCESS }
        - { path: ^/dbsc/main/register, roles: IS_AUTHENTICATED_FULLY }
```

`register` runs right after an interactive login and binds the current user, so it must require
authentication. `refresh` is called when the session may already have expired and authenticates
through the device proof alone, so it must be publicly reachable. Place these rules before any
broader rule that would otherwise cover the same paths.

The registration endpoint also protects itself: it refuses a request that is not authenticated, or
that is authenticated only by a remembered credential, and it only accepts the challenge issued at
the login of the same user. The registration path must therefore be served by the firewall that
holds the login session, so the endpoint can see who is logged in. Keep the access control rule as
a second layer.

Both endpoints are public URLs that do cryptographic work and write to your stores. Put them behind
your usual rate limiting; the [`challenge_limiter`](configuration.md#challenge_limiter) option caps
the refresh challenges of a single session.

Unless you set the [`origin`](configuration.md#origin) option, the origin a proof's `aud` claim is
checked against, and the one announced in the session configuration, is taken from the request
host. Set `origin`, or configure Symfony's
[trusted hosts](https://symfony.com/doc/current/reference/configuration/framework.html#trusted-hosts),
so that a proof signed for another site cannot be replayed under that site's `Host` header.

## Next step

When you are confident, let DBSC take over the long-lived credential. See
[Device-bound long-lived credential](replacement-mode.md).
