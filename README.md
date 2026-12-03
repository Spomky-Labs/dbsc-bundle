<p align="center"><img src="doc/logo.svg" alt="DBSC Bundle logo" width="128" height="128"></p>

# DBSC Bundle

**Device Bound Session Credentials (DBSC)** for Symfony. It protects authenticated sessions
from cookie theft by binding them to a hardware-backed private key (TPM) held by the user's
browser.

> Status: DBSC is generally available in Chrome (146+ on Windows, TPM-backed; 147+ on macOS,
> Secure Enclave-backed) and the bundle follows the current
> [DBSC specification](https://w3c.github.io/webappsec-dbsc/) editor's draft. The document is
> still a W3C draft, so minor protocol details may evolve; the bundle tracks them across releases.

## What it does

DBSC complements your existing authentication (passwords, WebAuthn, SSO). It does not change
how users log in: it hardens the credential that follows. After login the browser generates a
device-bound key pair and proves possession of it periodically, so a stolen cookie replayed
from another machine stops working. The browser drives all the cryptography; the server side is
one response header plus two endpoints, all provided by this bundle. Browsers without DBSC
support degrade gracefully.

## Installation

```bash
composer require spomky-labs/dbsc-bundle
```

## Getting started

Import the routes, enable DBSC on the firewall that handles login and open its two endpoints:

```yaml
# config/routes/dbsc.yaml
dbsc:
    resource: '@SpomkyLabsDbscBundle/config/routes.php'
```

```yaml
# config/packages/security.yaml
security:
    firewalls:
        main:
            device_bound_session: true
    access_control:
        - { path: ^/dbsc/main/refresh, roles: PUBLIC_ACCESS }
        - { path: ^/dbsc/main/register, roles: IS_AUTHENTICATED_FULLY }
```

Then add a `DeviceBoundSessionBadge` to your login passport, as you would a `RememberMeBadge`.

This is the **additive mode**: a short, device-bound cookie is issued alongside your existing
session, which stays authoritative. When you are ready, `authenticate: true` lets DBSC take over
the long-lived credential (the remember-me role). See [Adoption modes](doc/modes.md) for both.

Outside the `dev` and `test` environments the bundle requires persistent, shared stores for its
bindings and challenges; see [Production storage](doc/storage.md).

## Features

- Registration and refresh endpoints, one pair per firewall, with per-firewall configuration.
- Additive mode, or full replacement of remember-me by a device-bound credential
  (`IS_AUTHENTICATED_REMEMBERED`).
- Server-side enforcement of the cookie and session lifetimes, single-use challenges, cookie
  tokens stored as digests.
- Pre-provisioned challenges, to refresh in a single request.
- Federated sessions: a relying party shares the device key of a session provider.
- Optional unbound sessions (`none` algorithm) for browsers without a hardware key.
- Web profiler panel showing the configuration, the bindings and each DBSC exchange.

## Documentation

Full documentation lives in [`doc/`](doc/index.md):

- [Concepts and security model](doc/concepts.md)
- [Installation](doc/installation.md)
- [Configuration reference](doc/configuration.md)
- [Adoption modes](doc/modes.md)
- [Migrating from remember-me](doc/remember-me-migration.md)
- [Protocol and endpoints](doc/protocol.md)
- [Production storage](doc/storage.md)
- [Extending the bundle](doc/extending.md)
- [Upgrading from 0.3 to 0.4](doc/upgrade-0.4.md)

## License

MIT. See [LICENSE](LICENSE).
