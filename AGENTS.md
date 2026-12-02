# AGENTS.md: Developer & Agent Guidelines for `mesh-chat-p2p`

> **PRIMARY DIRECTIVE FOR ALL AGENTS:**
> `mesh-chat-p2p` is a **public, standalone, tightly scoped** peer-to-peer transport library.
> Do **NOT** add references to private parent repositories, sibling crate internals, or application UI concerns.

## 1. Repository & Dependency Boundaries

1. **Public, Self-Contained Crate (`MIT`):**
   - `Cargo.toml` may only reference vetted dependencies published on **crates.io**.
   - Never add `path` or private `git` dependencies.
   - Never reference private repositories, internal experiment IDs, or private documentation paths in code, comments, or tests.

2. **Decoupled Transport Boundary:**
   - `mesh-chat-p2p` handles **authenticated peer discovery, encrypted transport framing (Stage 1 LAN/mDNS/BLE, Stage 2 `iroh` internet P2P, and Stage 3 opt-in `tor` via `arti`), credit-based backpressure, bounded carrier store-and-forward caching (`CarrierCache`), opaque blob range transport, and opaque commit-fetch catch-up (`CommitFetchRequest`/`CommitFetchResponse`)**.
   - It never depends on `mesh-chat` internals, OpenMLS, or `redb` vault storage. Any group/membership/authorization policy is supplied by the caller via minimal traits (`FrameAuthenticator`, `BlobRangeResponder`, `CommitFetchResponder`).

3. **Defensive Ceilings & Resource Bounds:**
   - Always validate frame lengths, handshake sizes, and chunk counts **before** allocating buffers from untrusted network peers.
   - Enforce bounded in-flight credits (`CreditGate`) before forwarding inbound frames across FFI/port boundaries.

## 2. Verification Standard

Always verify changes with:

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
cargo test --no-default-features
```
