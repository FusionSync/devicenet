# AGENTS.md — Contributor & AI Agent Rules for `devicenet`

> **Start here**: Read [`WORLD.md`](../fusion/WORLD.md) (GitHub: [`https://github.com/FusionSync/fusion/blob/main/WORLD.md`](https://github.com/FusionSync/fusion/blob/main/WORLD.md)) first for the Fusion open-source matrix vision, glossary, layer map, and cross-repo design iron laws.

## 1. Repository Scope Boundary (L1 Endpoint Connectivity SDK)

`devicenet` (`@fusionsync/devicenet`, with unscoped compatibility alias in `alias/devicenet/`) is the **L1 endpoint connectivity SDK**.

- **In scope**: Cryptographic device identity, pluggable Discovery / Trust / Transport contracts, built-in TCP, WebRTC (with Tailscale `derper` STUN compatibility), Tailscale DERP (with BoringSSL-safe AES-256-GCM E2E encryption), Circuit Relay v2, prioritized dialing with fallback budgets, multiplexing, and background path upgrades.
- **Out of scope**: Control-plane servers, accounts, SQL databases, policy engines, DSH application protocols, or container/sandbox execution (owned by `fusion-control`, L2 application plugins, and `fusion-supervisor`).

## 2. Hard Prohibitions

1. **One-way dependency**: Never import or depend on `fusion-control`, `fusion-supervisor`, or any L2 application plugin package.
2. **Device-to-device encryption only**: Session keys are negotiated directly between participating devices; relays forward opaque ciphertext only.
3. **Node.js (OpenSSL) + Electron (BoringSSL) compatibility**: Never rely on algorithms missing in Electron BoringSSL (such as `chacha20-poly1305` via `node:crypto`).
4. **Keep `@fusionsync/devicenet` and `alias/devicenet` versions in lockstep**: Never publish without owner approval; always publish `@fusionsync/devicenet` before `alias/devicenet`.

## 3. Build and Test Commands

```bash
npm run typecheck
npm run build
npm test
node --test tests/alias-package.test.mjs
```

## 4. Commit Rules

- **Local commits only**: Never run `git push` or `npm publish` without explicit owner approval.
- **Commit identity**: `Ryan Carter <fusyn.top@gmail.com>`.
