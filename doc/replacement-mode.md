# Device-bound long-lived credential

When you are confident, DBSC takes over the long-lived re-authentication credential: the role a
remember-me cookie normally plays. Instead of a static, replayable remember-me cookie, the
long-lived credential becomes a short, device-bound cookie that the browser silently re-proves
and rotates through the refresh endpoint.

This page assumes you already run [additive mode](additive-mode.md). If you are coming from
Symfony's remember-me, the [remember-me migration guide](remember-me-migration.md) walks the whole
move step by step, with a fallback-safe path for unsupported browsers.

## Enabling it

Flip `authenticate` to true on the same firewall key:

```yaml
# config/packages/security.yaml
security:
    firewalls:
        main:
            device_bound_session:
                checkbox: _device_bound_session
                authenticate: true
```

That is the only change: the binding store already carries the user identifier and the digest of
the rotating cookie token from the additive phase, so there is no data migration. See the
[configuration reference](configuration.md) for every option.

## Recommended layering

Split the job a long-lived session cookie usually does on its own into three clear layers:

1. **Interactive login** (password, WebAuthn, SSO) establishes who the user is.
2. A **short session cookie** covers the active browsing session.
3. **DBSC** is the device-bound replacement for remember-me: the long-lived credential that
   re-authenticates the user once the short session has expired.

If your app currently relies on a long session cookie (long session, no remember-me), you move to
this layering by shortening the session and letting DBSC carry the durable part. Your firewall and
user provider stay exactly as they are.

## Authentication level

A request authenticated from the device-bound cookie is granted `IS_AUTHENTICATED_REMEMBERED`,
never `IS_AUTHENTICATED_FULLY`, exactly like a remember-me re-authentication. The authenticator
produces a token that the trust resolver classifies as remembered.

This means your existing guards keep working unchanged: routes or actions protected by
`IS_AUTHENTICATED_FULLY` (changing a password, payment, administrative operations) still require a
fresh interactive login, even on a known device. Normal browsing protected by a role or by
`IS_AUTHENTICATED_REMEMBERED` is served from the device-bound cookie.

## Login-method agnostic

The authenticator does not care how the user logged in. At registration the binding records the
identifier of whoever was authenticated (password, WebAuthn, SSO, anything), and on a later
request the user is reloaded by identifier from the firewall's user provider. There is no coupling
to a particular login mechanism.

## What this protects

A stolen cookie cannot be turned into a durable session:

- A copied **bound cookie** stops working once its lifetime (plus the leeway) has passed, or as soon
  as the legitimate browser refreshes. It cannot be used to register another device key, because
  registration refuses remembered authentications.
- A **session opened from the bound cookie** (the session that follows a device-bound
  re-authentication) is not trusted on its own. On every request the bound cookie is verified
  again, and the session loses its authentication as soon as that cookie is missing, rotated away
  or expired. A copied session cookie of that kind is worth no more than the bound cookie.
- A copied session cookie cannot register a device key either: registration requires the challenge
  issued at that user's own login.

One window remains: the **session opened by the interactive login itself**. It is an ordinary
Symfony session, not tied to the bound cookie, so a copy of its cookie stays usable for as long as
that session lives, and a session that is used keeps itself alive. Keep that session short and
give it an absolute lifetime, so the device-bound credential takes over quickly. Set
`session_lifetime` so a binding does not live forever.

## Ending a device-bound session

A binding ends in one of four ways:

- **Logout.** The bundle deletes the binding of the device that logs out and clears its cookie. No
  wiring is needed.
- **`session_lifetime`.** Once it has elapsed, the cookie is refused and the next refresh deletes
  the binding. It is `null` by default, which never expires: set it.
- **Revocation by your application.** The bundle does not know when a password changes. Unlike
  Symfony's remember-me, whose cookie stops working when the password hash changes, a binding
  survives a password change until you delete it. Call
  `SessionBindingRepository::deleteByUserIdentifier()` on a password change or reset, on "sign out
  everywhere" and when an account is deactivated:

  ```php
  use SpomkyLabs\DbscBundle\Session\SessionBindingRepository;
  use Symfony\Component\DependencyInjection\Attribute\Autowire;

  public function __construct(
      #[Autowire(service: 'dbsc.binding_repository.main')]
      private SessionBindingRepository $bindings,
  ) {
  }

  public function onPasswordChanged(UserInterface $user): void
  {
      $this->bindings->deleteByUserIdentifier($user->getUserIdentifier());
  }
  ```

  The service id is `dbsc.binding_repository.<firewall>`; you can also inject your own repository
  service directly.
- **The user checker.** The user is reloaded from the user provider and passed through the
  firewall's user checker on every device-bound authentication, so a disabled account is refused
  even while its binding exists.

Deleting a binding takes effect at once: the bound cookie no longer matches anything, so the next
request it authenticates is refused, and so is the next refresh. It does not end a session opened by
an interactive login, which is an ordinary Symfony session; invalidate those the way you already do.

## Telling bound and unbound sessions apart

If the firewall accepts the [`none` algorithm](protocol.md#unbound-sessions-the-none-algorithm),
some sessions are not bound to a device key. The security token says which:

```php
use SpomkyLabs\DbscBundle\Security\DeviceBoundSessionToken;

$token = $security->getToken();
$deviceBound = $token instanceof DeviceBoundSessionToken && $token->isDeviceBound();
```

Require a device-bound session, or a fresh login, for sensitive actions.
