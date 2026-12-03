# Configuration reference

DBSC is configured per firewall, under the `device_bound_session` key of the firewall that should
use it. A firewall enables DBSC, and tunes its endpoints, cookie, accepted algorithms and stores,
in one place. The only global setting is [federation](#federation-global), because the
`/.well-known/device-bound-sessions` document is per origin, not per firewall.

Every option has a sensible default, so `device_bound_session: true` is enough to start (additive
mode, opt-in by the `_device_bound_session` checkbox). The full tree with its defaults:

```yaml
# config/packages/security.yaml
security:
    firewalls:
        main:
            device_bound_session:
                # When to request registration at login
                # Always request registration at login (ignores the checkbox).
                always: false
                # Request parameter (checkbox input name) that opts in when "always" is false.
                checkbox: _device_bound_session

                # Adoption mode
                # Authenticate requests from the bound cookie (remember-me replacement).
                # false keeps the additive mode (the session stays authoritative).
                authenticate: false

                # Endpoints
                # Paths of the two endpoints. null derives /dbsc/<firewall>/{register,refresh}.
                register: null
                refresh: null

                # Protocol
                # Accepted JWS signature algorithms for the device-bound key.
                # DBSC mandates ES256 and RS256; only algorithms registered as services are usable.
                # Adding 'none' accepts unbound sessions from browsers that cannot hold a device
                # key: DBSC session management, but NO cookie-theft protection (see protocol.md).
                algorithms: ['ES256', 'RS256']
                # Refuse a proof without an "aud" claim (a present claim is always checked).
                require_audience: false
                # Origin of the application (e.g. https://app.example.com), used to check "aud" and
                # announced in the session configuration. null takes it from the request host.
                origin: null
                # Service id of a rate limiter factory capping the refresh challenges of a session.
                challenge_limiter: null
                # Lifetime of a single-use challenge, in seconds.
                challenge_ttl: 300
                # Attach the next refresh challenge to successful registration/refresh responses,
                # so the browser skips the unsigned request and its 403 on the next refresh.
                # Each such challenge lives cookie.lifetime + challenge_ttl seconds in the store.
                preprovision_challenge: false

                # Lifetimes
                # Lifetime of the credential (the binding), in seconds, independent of the cookie.
                # null never expires.
                session_lifetime: null

                # Session scope
                # Paths kept out of the session scope so their requests never trigger a refresh.
                scope_exclude_paths: []
                # Emit a site-scoped session (include_site: true) instead of origin-scoped.
                include_site: false
                # Origins allowed to initiate a refresh (empty omits the field).
                allowed_refresh_initiators: []

                # Storage (null = per-firewall in-memory, dev/test only)
                binding_repository: null
                challenge_store: null

                # Bound cookie
                cookie:
                    name: 'dbsc_session'
                    lifetime: 600
                    leeway: 30
                    path: '/'
                    domain: null
                    secure: true
                    http_only: true
                    same_site: 'lax'  # one of: lax, strict, none
```

## Options

### `always` and `checkbox`

When `always` is true, registration is requested at every login on this firewall. Otherwise it is
requested only when the login request carries the `checkbox` parameter (a ticked checkbox input).
They mirror Symfony's `always_remember_me` and `remember_me_parameter`. See
[Adoption modes](modes.md).

### `authenticate`

`false` (default) keeps the **additive mode**: the bound cookie is issued and refreshed, but the
session stays authoritative. `true` switches to **full replacement**: the device-bound
authenticator turns the bound cookie into the long-lived credential (a remember-me replacement).
See [Adoption modes](modes.md).

### `register` and `refresh`

The paths of the two endpoints, announced to the browser in the session configuration. Left at
`null`, they default to `/dbsc/<firewall>/register` and `/dbsc/<firewall>/refresh`, so two
firewalls never collide. Set them explicitly to choose your own URLs. The
[route loader](installation.md#routes) generates one route pair per firewall from these paths.

### `algorithms`

The signature algorithms this firewall accepts on registration and refresh proofs. The list is
intersected with the algorithms registered as services (see
[Extending the bundle](extending.md#algorithms)). Keep it to `ES256` and `RS256` unless you have a
specific reason to widen it.

The device key must match the algorithm of the proof: an `ES256` proof only verifies with a `P-256`
key (`ES384` with `P-384`, `ES512` with `P-521`), and an RSA key must be at least 2048 bits long.

Listing `none` accepts sessions that are **not bound to a device key**, for browsers that cannot
hold one. They get the short cookie and the refresh cadence but no protection against cookie theft.
Leave it out unless you need it, and read
[Unbound sessions](protocol.md#unbound-sessions-the-none-algorithm) first.

### `require_audience`

A proof whose `aud` claim is present is always checked against the URL of the endpoint it was sent
to. A proof without the claim is tolerated by default, because the single-use challenge already
binds it to its context. Set `require_audience: true` to refuse it instead. Do so once the browsers
you support all send the claim, and whenever several firewalls share a challenge store or a binding
repository, so a proof made for one endpoint is never accepted by another.

### `origin`

The origin of your application: scheme, host and optional port, without a path
(`https://app.example.com`). The bundle uses it to build the URL a proof's `aud` claim must match,
and announces it in the session configuration.

With `null` (default) the origin is taken from the host of the incoming request. That is only safe
when the application answers to a fixed set of hosts. Otherwise a proof the browser signed for
another site that shares the device key (a federated relying party, for instance) can be replayed
against your refresh endpoint under that site's `Host` header, and its `aud` claim then matches.
Set `origin`, or restrict the accepted hosts with Symfony's
[trusted hosts](https://symfony.com/doc/current/reference/configuration/framework.html#trusted-hosts);
a session provider should do both and enable `require_audience`.

```yaml
origin: 'https://app.example.com'
```

An application served on several hosts by the same firewall must leave `origin` to `null` and rely
on trusted hosts.

### `challenge_ttl`

How long an issued challenge stays valid, in seconds (at least `1`). Challenges are single use: a
presented challenge is consumed whether the proof is accepted or not. A short lifetime is
recommended.

### `challenge_limiter`

The refresh endpoint is public and stores one challenge for every request that names a live session
without a valid proof. `challenge_limiter` takes the service id of a
`Symfony\Component\RateLimiter\RateLimiterFactoryInterface` (install `symfony/rate-limiter`) and
caps how many challenges one session may request; beyond it the endpoint answers `429` with a
`Retry-After` header and stores nothing. Challenges attached to a successful response by
`preprovision_challenge` are not counted.

```yaml
# config/packages/rate_limiter.yaml
framework:
    rate_limiter:
        dbsc_challenge:
            policy: sliding_window
            limit: 30
            interval: '1 minute'
```

```yaml
challenge_limiter: limiter.dbsc_challenge
```

Keep the limit well above normal use: when the bound cookie expires, the browser may start several
refreshes at once (see [`scope_exclude_paths`](#scope_exclude_paths)). With `null` (default) there
is no limit, so rate-limit the endpoint by other means.

### `preprovision_challenge`

By default every refresh takes two requests: an unsigned one answered by a `403` carrying the
challenge, then the signed one. With `preprovision_challenge: true` the bundle attaches the next
challenge to each successful registration and refresh response, the browser caches it, and the next
refresh is a single signed request.

The cost is storage: each active session keeps one challenge in the store for
`cookie.lifetime + challenge_ttl` seconds. A browser that lost its cached challenge falls back to
the two-request exchange. See [Protocol](protocol.md#pre-provisioned-challenges).

### `session_lifetime`

How long the **credential** (the binding) stays valid, in seconds, independently of the cookie.
This is the durable, remember-me-like part: as long as the binding is valid, refreshes succeed and
the user stays signed in even across cookie expiries and browser restarts. Once
`createdAt + session_lifetime` is reached, the bound cookie is refused on every request, the refresh
endpoint terminates the session and deletes the binding, and the user must log in interactively
again. `null` (default) never expires; any other value must be at least `1`.

Think of the two lifetimes as distinct knobs: `cookie.lifetime` (short, e.g. minutes) controls how
often the browser refreshes; `session_lifetime` (long, e.g. 30 days) controls how long the login
itself lasts.

### `scope_exclude_paths`

Paths kept out of the session scope, so requests to them never trigger a refresh. When the cookie
expires, the browser performs one deferred refresh per concurrent in-scope request before sending
it; on a page that loads many assets this produces a burst of refreshes. Excluding static-asset
paths removes most of that churn:

```yaml
scope_exclude_paths: ['/assets', '/build', '/bundles']
```

The refresh endpoint's own path is always excluded by the browser, so you do not need to list it.

### `include_site`

By default the session is origin-scoped (`include_site: false`): it covers only the exact scheme,
host and port that registered it. Set `include_site: true` to make it site-scoped, so the binding
also covers subdomains of the same registrable domain. Origin-scoped is the safer default; widen it
only when sessions legitimately span subdomains.

### `allowed_refresh_initiators`

Origins, other than the session's own origin, that the browser may let initiate a refresh — for
example a cross-origin context that embeds your application. Left empty (the default), the field is
omitted and only the session's origin can drive refreshes. List the full origins (scheme, host and
optional port), not bare hostnames:

```yaml
allowed_refresh_initiators:
    - 'https://app.example.com'
    - 'https://admin.example.com:8443'
```

### `binding_repository` and `challenge_store`

The service ids of your persistent stores for this firewall. Left at `null`, the bundle uses
in-memory stores that are wiped on every process and not shared between nodes, fine for
development and tests only. Outside the `dev` and `test` environments both options are required:
the container refuses to compile a firewall that would run on the in-memory stores. See
[Production storage](storage.md).

### `cookie`

The attributes of the short-lived device-bound cookie. `lifetime` (at least `1`) controls how often
the browser refreshes; a short value (a few minutes) is typical. Keep `secure: true`, `http_only: true` and an
appropriate `same_site`.

The server enforces `lifetime` itself, not only the browser: each cookie value carries the time it
was issued, and it is refused once `lifetime + leeway` seconds have passed. A copied cookie
therefore stops working on schedule even when the legitimate browser is idle or offline and never
refreshes. `leeway` (default `30`) absorbs network latency and clock drift between nodes; keep it
small.

> **Cookie-prefix names are allowed.** The DBSC specification places no restriction on the bound
> cookie name, so a `__Host-` or `__Secure-` prefix is fine (e.g. `__Host-dbsc_session`). A `__Host-`
> name additionally requires `secure: true`, `path: /` and no `domain` — the bundle's defaults
> already satisfy that. The default stays the unprefixed `dbsc_session` for the broadest
> compatibility; set a prefixed name explicitly if you want the extra browser-enforced guarantees.

## Logout

Logout cleanup is automatic: a per-firewall `LogoutEvent` listener deletes the binding (so the
cookie can no longer be refreshed) and clears the bound cookie, exactly as Symfony's remember-me
clears its persistent token and cookie. No application wiring is required.

The binding is found from the bound cookie, from the security token when the user was
authenticated from that cookie, and from the HTTP session it was registered in, so it is deleted
even when the browser no longer sends the (expired) bound cookie. Only the binding of the device
that logs out is deleted.

## Multiple firewalls

Because configuration is per firewall, each firewall gets its own isolated graph: its own cookie,
endpoints, algorithms and stores. Two firewalls can run DBSC in different modes side by side, for
example an additive `main` firewall and a full-replacement `admin` firewall, without sharing any
state.

Give each firewall its own cookie name, and its own stores. If two firewalls must share a challenge
store or a binding repository, enable `require_audience` on both so a proof made for one endpoint
is not accepted by the other. The registration endpoint of a firewall must be served by that
firewall, since it reads the logged-in user from it.

## Web profiler

With `symfony/web-profiler-bundle` installed, the profiler gets a DBSC panel with three tabs:

- **Endpoint activity**: for a request to a registration or refresh endpoint, the outcome, the
  decoded proof, the challenge issued and the cookie set or cleared.
- **Login registration**: the `Secure-Session-Registration` header emitted by a login, and the
  `Secure-Session-Skipped` header when the browser sent one.
- **Firewalls & configuration**: the resolved options of every DBSC firewall and, when the request
  carries a bound cookie, the binding it matches (session identifier, user, key, bound or unbound).

The registration and refresh requests are made by the browser itself, not by your pages, so look
for them in the profiler's request list rather than in the toolbar. The proof is decoded for
display only; its signature is not verified by the panel.

## Federation (global)

Federated sessions let a relying party register a session that shares the device key of a session
on an identity/session provider (see [Protocol](protocol.md#federated-sessions-key-sharing)). The
browser only does so if both origins publish a matching `/.well-known/device-bound-sessions`
document, which the bundle serves from this global configuration. A site is either a relying party
or a provider, never both (the spec forbids a document carrying both keys):

```yaml
# config/packages/dbsc.yaml
dbsc:
    federation:
        # Relying party: the origin of the provider whose device keys this site reuses.
        provider_origin: null
        # Session provider: origins allowed to register sessions sharing this site's keys.
        relying_origins: []
        # Session provider, optional: origins allowed to register site-scoped sessions here.
        registering_origins: []
```

When nothing is set, no document is served. The route (`dbsc_well_known`, `GET
/.well-known/device-bound-sessions`) must be publicly reachable: browsers fetch it without
credentials.
