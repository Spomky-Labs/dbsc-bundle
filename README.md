<p align="center"><img src="doc/logo.svg" alt="DBSC Bundle logo" width="128" height="128"></p>

# DBSC Bundle

[![CI](https://github.com/Spomky-Labs/dbsc-bundle/actions/workflows/integrate.yml/badge.svg)](https://github.com/Spomky-Labs/dbsc-bundle/actions/workflows/integrate.yml)

[![Latest Stable Version](https://poser.pugx.org/spomky-labs/dbsc-bundle/v/stable.svg)](https://packagist.org/packages/spomky-labs/dbsc-bundle)
[![Total Downloads](https://poser.pugx.org/spomky-labs/dbsc-bundle/downloads.svg)](https://packagist.org/packages/spomky-labs/dbsc-bundle)
[![Latest Unstable Version](https://poser.pugx.org/spomky-labs/dbsc-bundle/v/unstable.svg)](https://packagist.org/packages/spomky-labs/dbsc-bundle)
[![License](https://poser.pugx.org/spomky-labs/dbsc-bundle/license.svg)](https://packagist.org/packages/spomky-labs/dbsc-bundle)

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
the long-lived credential (the remember-me role). See
[Adoption modes](https://docs.spomky-labs.com/dbsc/latest/modes/) for both.

Outside the `dev` and `test` environments the bundle requires persistent, shared stores for its
bindings and challenges; see [Production storage](https://docs.spomky-labs.com/dbsc/latest/storage/).

## Features

- Registration and refresh endpoints, one pair per firewall, with per-firewall configuration.
- Additive mode, or full replacement of remember-me by a device-bound credential
  (`IS_AUTHENTICATED_REMEMBERED`).
- Server-side enforcement of the cookie and session lifetimes, single-use challenges, cookie
  tokens stored as digests.
- Pre-provisioned challenges, to refresh in a single request.
- Federated sessions as a relying party: the site reuses the device key of its session provider.
- Optional unbound sessions (`none` algorithm) for browsers without a hardware key.
- Web profiler panel showing the configuration, the bindings and each DBSC exchange.

## Documentation

The documentation is at **<https://docs.spomky-labs.com/dbsc/>**, one version per maintained branch.

* [Concepts and security model](https://docs.spomky-labs.com/dbsc/latest/concepts/)
* [Installation](https://docs.spomky-labs.com/dbsc/latest/installation/)
* [Configuration reference](https://docs.spomky-labs.com/dbsc/latest/configuration/)
* [Adoption modes](https://docs.spomky-labs.com/dbsc/latest/modes/)
* [Migrating from remember-me](https://docs.spomky-labs.com/dbsc/latest/remember-me-migration/)
* [Protocol and endpoints](https://docs.spomky-labs.com/dbsc/latest/protocol/)
* [Production storage](https://docs.spomky-labs.com/dbsc/latest/storage/)
* [Extending the bundle](https://docs.spomky-labs.com/dbsc/latest/extending/)
* [Upgrading from 0.3 to 0.4](https://docs.spomky-labs.com/dbsc/latest/upgrade-0.4/)

## Support

I bring solutions to your problems and answer your questions.

If you really love that project, and the work I have done or if you want I prioritize your issues, then you can help me out for a couple of :beers: or more!

-   [Become a sponsor](https://github.com/sponsors/Spomky)
-   [Become a Patreon](https://www.patreon.com/FlorentMorselli)

## Contributing

Requests for new features, bug fixes and all other ideas to make this project useful are welcome.

Please report all issues in [the repository bug tracker](https://github.com/Spomky-Labs/dbsc-bundle/issues).

Also make sure to [follow these best practices](.github/CONTRIBUTING.md).

## Security Issues

If you discover a security vulnerability within the project, please **don't use the bug tracker and don't publish it publicly**.
Instead, all security issues must be sent to security [at] spomky-labs.com; see the [security policy](SECURITY.md).

## Licence

This project is released under the [MIT licence](LICENSE).
