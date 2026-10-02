# cxch: Exchange

Automatic give-first peer-to-peer private-profile exchange. Only the profile owner releases its current key after the authoritative guard and contact checks. Keys never travel through the Forum.

Implementation is in progress. No integration or coverage acceptance is claimed.

`Offer` and `inspect` now bind and validate a give-first private-profile opening
using the real Profile, Envelope and Guard owners. No outgoing key-release path
is exposed before live authority and shared durable checkpoint integration.
[Contract and remaining integration](docs/CONTRACT.md).

## Scope

### Purpose

`cxch` automatically decides, by the owner's rules, who receives the key to a member's private profile, peer to peer with give-first look-back.

### Owns

| Area | What `cxch` does |
|---|---|
| Give-first requests | Key requests carry the requester's own current key first. |
| Owner re-check | The owner re-checks both public bundles, blocks, expiry, and rules before any release. |
| Notices | Every accept and reject notifies the owner with full reasons; a rejected requester learns only the failing field. |
| Received keys | Received profiles are opened and approved keys are cached in the Vault under the exact owner and revision. |
| Transport | Profile ciphertext travels through Link; exchange calls travel peer to peer through Mesh. |

### Never

| `cxch` never |
|---|
| Adds manual approval. |
| Sends keys through servers or Forum, even as fallback, or performs a blind swap through `cfrm`. |
| Releases another owner's cached key. |
| Checks private data at `cfrm`. |
| Leaks the owner's rules or values. |
| Counts public-card views. |
| Issues match tokens in the current scope. |

### States

Idle, own key offered, checking, then released, rejected, or expired. An accepted key is cached with its exact owner and revision.

### Test obligations

| Area | What tests prove |
|---|---|
| Give-first flow | The requester supplies a working key to its own current profile first, the owner re-checks, and accept gives mutual look-back. |
| Rejection privacy | Reject names only the failing field; both outcomes notify the owner while public reads do not. |
| Failure handling | Stale ciphertext, changed rules, and forged requesters fail; rejected keys are discarded. |
| Safety | A replay journal is kept and no key appears in Forum traffic. |
| General discipline | Identical native and Wasm test vectors, full line and branch coverage with real round trips, injected delay, duplication, loss, cancellation, clock regression, corruption, and storage conflicts, atomic publication, per-community isolation, and bounded work with no secrets in errors. |
