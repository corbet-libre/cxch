# cxch: Exchange

Automatic give-first peer-to-peer private-profile exchange. Only the profile owner releases its current key after the authoritative guard and contact checks. Keys never travel through the Forum.

Implementation is in progress. No integration or coverage acceptance is claimed.

`Offer` and `inspect` now bind and validate a give-first private-profile opening
using the real Profile, Envelope and Guard owners. No outgoing key-release path
is exposed before live authority and shared durable checkpoint integration.
[Contract and remaining integration](docs/CONTRACT.md).

## Scope

Exchange owns automatic give-first private-profile key exchange between members.
A request carries the requester's working current key first. The profile owner
rechecks both public publications, blocks, expiry and rules through their owners
before releasing its own current key. Profile ciphertext is read through Link;
keys and exchange calls travel peer to peer through Mesh.

The owner receives every accept/reject notice with full reasons; a rejected
requester learns only the failing field. Received approved keys are cached in the
Vault for the exact owner/revision. Exchange never adds manual approval, releases
someone else's cached key, reveals owner rules/values, counts public-card views,
or sends keys through Forum. Match tokens are outside the initial scope.

Its lifecycle is idle, own-key offered, checking, then released/rejected/expired.
Publication requires authenticated current authority and one combined durable
checkpoint, including replay state and pending outputs. Tests must prove working
give-first keys, mutual look-back, restricted rejection detail, owner notices,
replay safety, discard on rejection, changed/forged inputs and no key in Forum
traffic. [The contract](docs/CONTRACT.md) separates implemented local inspection
from the pending authenticated exchange and release adapters.
