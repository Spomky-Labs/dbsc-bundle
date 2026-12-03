# Changelog

All notable changes to this project will be documented in this file, in reverse chronological order by release.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.4.0 - TBD

### Added

- `none` algorithm (spec: unsigned proofs from a browser that cannot bind a key). Off by default; a firewall opts in by listing `'none'` in `algorithms`. Such sessions get DBSC session management but no cookie-theft protection, are recorded with the `{"kty":"none"}` placeholder key (`DeviceProof::UNBOUND_KEY`), and can be told apart with `SessionBinding::isDeviceBound()` and, in replacement mode, `DeviceBoundSessionToken::isDeviceBound()`. The proof verifier now checks the key type against the proof algorithm before verifying, so an unsigned proof can never refresh a device-bound session (and vice versa). The profiler flags unbound bindings.
- `preprovision_challenge`: per-firewall option attaching the next refresh challenge (`Secure-Session-Challenge` with the session `id`) to successful registration and refresh responses, so a supporting browser signs it directly and skips the unsigned request and its `403` on the next refresh. Pre-provisioned challenges live `cookie.lifetime + challenge_ttl` seconds. Off by default. The `ChallengePreprovisionerInterface` is the extension point; `ChallengeManagerInterface::issue()` accepts an optional TTL override.
- Federated sessions (key sharing, spec § 8.11). Relying party: `DeviceBoundSessionBadge::setProvider(new SessionProvider($url, $sessionId, $keyThumbprint))` emits the `provider_key`, `provider_session_id` and `provider_url` registration parameters, binds the expected thumbprint to the challenge and rejects a registration proof whose embedded key does not hash to it. Session provider: `SessionBinding::keyThumbprint()` (and `DeviceProof::keyThumbprint()`) expose the SHA-256 JWK thumbprint to hand to relying parties. Both: the new global `dbsc.federation` configuration (`provider_origin` or `relying_origins` / `registering_origins`, mutually exclusive as the spec requires) serves `/.well-known/device-bound-sessions` through the `dbsc_well_known` route. `ChallengeManagerInterface::issue()` accepts the provider key as a third argument; the profiler shows the provider parameters of a registration.

### Changed

- Documentation now reflects that DBSC is generally available in Chrome (146+ on Windows, 147+ on macOS) rather than an origin-trial feature; the protocol implemented by the bundle (`Secure-Session-*` headers, `jwk` protected header, `403` challenge with `id`, `continue: false`, `Secure-Session-Skipped`, `allowed_refresh_initiators`) matches the current editor's draft.
- Composer branch alias, supported-versions table and security policy links now point at this project and its maintained release branches.

### Deprecated

- Nothing.

### Removed

- Nothing.

### Fixed

- `web-token/jwt-library` now requires `^4.2`: releases before 4.0.7/4.1.7 carry a `JWSVerifier` algorithm-confusion advisory (GHSA-jc38-x7x8-2xc8) among others, and the bundle relies on that verifier for every device proof.
- QA tooling: the ECS configuration no longer imports the `PHPUNIT`, `SYMPLIFY` and `STRICT` sets removed in ECS 13 (the strict fixers are registered individually) and uses the fluent configuration API; Castor defines `CASTOR_USE_CHDIR`.

## 0.3.0 - 2026-06-06

### Added

- `authorization` round-trip: `DeviceBoundSessionBadge::setAuthorization()` makes the bundle emit an `authorization` parameter in the `Secure-Session-Registration` header, bind it to the challenge, and verify the registration proof echoes it back unchanged (spec § 9.10). Lets you tie a registration to a value only your backend can vouch for.
- `Secure-Session-Skipped`: the bundle now logs (notice level) when a browser reports it skipped DBSC for a session (refresh endpoint unreachable, server error, or quota exceeded), to help spot a misbehaving endpoint.
- `include_site`: per-firewall option to emit a site-scoped session (`include_site: true`) instead of the origin-scoped default.
- `allowed_refresh_initiators`: per-firewall option listing origins allowed to initiate a refresh; emitted in the session config document only when non-empty.
- Web profiler panel overhaul: the DBSC collector now surfaces the full per-firewall configuration (registration trigger, session lifetime, scope, cookie attributes, persistent vs in-memory stores) and captures the registration/refresh exchange — submitted proof (JWS decoded for display), issued challenge, rotated or cleared bound cookie, and outcome — whenever the request hits a DBSC endpoint, so the profile of an otherwise headless `fetch()` carries the exchange. The panel is laid out in native tabs.
- Project logo (`docs/logo.svg`) and a matching grayscale toolbar/menu icon for the profiler: a bitten session cookie sealed with a padlock badge, conveying the device-bound, remember-me-like credential at a glance.

### Changed

- The registration proof's embedded public key is now read from the `jwk` protected header first (the current draft), falling back to the legacy `key` payload claim for compatibility.
- Proof verification now checks the `aud` claim against the endpoint URL when the browser includes it (a missing claim is tolerated), binding a proof to the endpoint it was minted for.
- An expired session (its `session_lifetime` elapsed) is now ended gracefully on refresh with a `200` `continue: false` document and a cleared bound cookie, instead of a `401`. Unknown sessions still terminate with a `401` so their existence is not confirmed.

### Fixed

- Corrected the cookie-name guidance: the DBSC spec places no restriction on the bound cookie name, so `__Host-`/`__Secure-` prefixes are allowed (a `__Host-` name requires `secure`, `path=/` and no `domain`, which the defaults satisfy). The default stays the unprefixed `dbsc_session` for the broadest compatibility. The previous "browsers reject prefixed cookies" note (0.2.0) was inaccurate.

## 0.2.0 - 2026-06-05

### Added

- `session_lifetime`: lifetime of the device-bound credential (the binding), in seconds, independent of the short cookie. The refresh endpoint honours the binding until `createdAt + session_lifetime`, then terminates the session. This is the durable, remember-me-like part; the cookie stays short.
- `scope_exclude_paths`: paths kept out of the session scope (e.g. `/assets`, `/build`), so their requests never trigger a refresh. The browser fires one deferred refresh per concurrent in-scope request when the cookie expires; excluding static assets removes most of that churn.
- Automatic logout cleanup: a per-firewall `LogoutEvent` listener deletes the binding from the repository (so the cookie can no longer be refreshed) and clears the bound cookie, the same way `RememberMeListener` clears its persistent token and cookie. No application wiring required.

### Changed

- The default bound cookie name is now `dbsc_session` (was `__Host-Http-dbsc_session`). Browsers reject `__Host-`/`__Secure-` prefixed cookies as DBSC bound credentials, so the prefixed default silently failed registration.
- The session scope is now origin-scoped (`include_site: false`) with an explicit host `include` rule. The previous `include_site: true` with an empty specification was not maintained by Chrome on every origin.

### Fixed

- Refresh challenge handshake: the challenge is now returned with `403` and the required `id` structured-field parameter (`"<challenge>";id="<session>"`). The previous `401` is a `4xx` that makes the browser terminate the session, so the handshake never completed.
- The refresh endpoint now terminates the session with a `4xx` on an unknown or expired binding, instead of looping challenges.

## 0.1.0 - 2026-06-05

### Added

- Initial release. Device Bound Session Credentials wired per firewall via a `device_bound_session` authenticator factory.
- Additive mode (a device-bound cookie issued alongside the session) and replacement mode (`authenticate: true`, the bound cookie becomes the long-lived, remember-me-level credential).
- Registration and refresh endpoints, opt-in through a `DeviceBoundSessionBadge` on the login passport (always or from a checkbox parameter).
- A lazy device-bound authenticator that never overrides a token already established for the request (e.g. from the session), like remember-me.
- Pluggable persistent `SessionBindingRepository` and `ChallengeStore`, tagged JWS algorithm provider, and a web profiler panel.
