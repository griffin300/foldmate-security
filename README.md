# Foldmate security code

This repository holds the source of the parts of [Foldmate](https://github.com/griffin300/foldmate-releases) that keep your data and your computer safe, so anyone can read and audit them. It is published under the Apache License 2.0. The rest of Foldmate stays under the Foldmate License.

Each release of Foldmate gets a tag here with the exact source it was built from.

| Tag | Foldmate version | Source commit |
|---|---|---|
| `v1.1.77` | 1.1.77 (released 2026-12-24) | `21d1b76a48e8bfe44080d41087446b030f6d6695` |
| `v1.1.76-r2` | 1.1.76, adds the local web server | `b91442096a3f4de2e4406c4a56e6332d99d8be99` |
| `v1.1.76` | 1.1.76 (released 2026-12-08) | `b91442096a3f4de2e4406c4a56e6332d99d8be99` |

`MANIFEST.sha256` lists the SHA-256 of every file in the tag.

## What is here

**Your data at rest**
- `secure_store.py`: how the profile (chats, settings, memories) is encrypted on disk, with its key held by Windows DPAPI.
- `profile_storage.py`: where profiles live and how they are opened.
- `api_keys.py`, `domain_vault.py`: how cloud API keys and site sign-ins are stored.

**Who can reach the app on your computer**
- `run.py`: starts the app's server on 127.0.0.1 only and makes the launch key, kept on disk under Windows DPAPI.
- `launch.py`: opens the app window with that key.
- `web.py`: the local web server. It answers only requests addressed to 127.0.0.1, trades the launch key once for a strict session cookie and a CSRF token (the key then changes); API calls need the cookie, and every change also needs the CSRF token and the app's own origin. It also holds the app's other routes.

**What leaves your computer**
- `lockdown.py`: Lockdown. While it's on, Foldmate opens no connection off this computer: web research, downloads, connectors, cloud models and update checks are refused, and commands that act as you are paused.
- `research_route.py`, `engine_tor.py`, `tor_bundle.py`: Private search, the switch that sends web searches and page reads through Tor. It is off by default; a setting that can't be read keeps Tor on.
- `cloud_transport.py`, `zen_tunnel.py`: how cloud models are reached when you choose one.
- `loopback_http.py`: the one TLS setup Foldmate's own HTTPS connections share (certificate checks).

**What the AI may do**
- `approval_modes.py`: the approval modes (Ask every time, Approve for me, Full access) and what each allows.
- `locks.py`, `locks_web.py`, `imagine_locks.py`: locked folders and what stays hidden while they are closed.

**The Wallet**
- `wallet.py` and `wallet_*.py`: the password, card and address vault, its encryption, recovery key, purchase limits, site matching and how the model only ever sees which item to use.

**Updates**
- `updates.py`, `update_card.py`, `updates_web.py`: how updates are checked and verified. Every release manifest must carry a valid Ed25519 signature from a pinned key before anything is installed.

**Phone access**
- `remote_access.py`, `remote_control.py`, `remote_screen.py`, `remote_web.py`, `relay_link.py`: pairing a phone, what a paired phone may do, and the relay for phones away from home.

**Containing programs**
- `windows_job.py`, `posix_job.py`, `native_guard.py`, `container_engine.py`: how commands and engines run inside job objects or containers with limits.

The `tests/` folder holds the security and unit tests for these modules. They import other parts of Foldmate, so they don't run on their own; they show what each guarantee is checked against.

## What is not here

The user interface, model engines, the Imagine and Code features, and the build and release tooling. Private signing keys are never in source.

## Reporting a vulnerability

Please use **Report a vulnerability** on this repository's Security tab. Reports go privately to the maintainer.
