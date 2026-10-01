# cxch: Exchange

Automatic give-first peer-to-peer private-profile exchange. Only the profile owner releases its current key after the authoritative guard and contact checks. Keys never travel through the Forum.

Implementation is in progress. No integration or coverage acceptance is claimed.

`Offer` and `inspect` now bind and validate a give-first private-profile opening
using the real Profile, Envelope and Guard owners. No outgoing key-release path
is exposed before live authority and shared durable checkpoint integration.
[Contract and remaining integration](docs/CONTRACT.md).
