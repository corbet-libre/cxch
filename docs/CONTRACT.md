# Exchange contract

Exchange binds an automatic give-first request to a community, requester/owner,
both exact publication revisions/public-and-encrypted digests, nonce and exclusive
deadline. Offer parsing is bounded to 4096 bytes and pending metadata has a
300-second technical ceiling; runtime policy may require a shorter lifetime.

`inspect` rechecks original publications using Search's shared Profile/Guard
validation, verifies the complete transcript, and consumes the received opaque
Envelope key to open the requester's exact full signed profile through Profile.
Envelope authenticates before Profile's bounded cprz/Padme expansion and Guard
validation. The offered key is dropped on every success/refusal path; Inspection
contains a local look-back and Guard decision, not a retained key or authority.

A private look-back is local to the owner. A remote rejection uses only Guard's
`requester_fields()` projection, never rule values, indices or detailed reasons.
Offer has no general Deserialize and Inspection has no serialization or Debug.
No key enters the Forum or a public Member-door result.

Implemented now: bounded offer binding and real local give-first inspection.
Pending: authenticated Mesh peer encryption, live current Contacts/G3 authority,
replay journal and a combined Vault candidate/checkpoint, then accept/reject
notification and owner-key release. None is replaced by an accepting fixture,
callback success, or transport ACK. Inspection alone authorizes no network output.
Only the profile owner may release that profile's current key; cached peer keys
are never a release source. Public card reads cause no look-back notification.

Tests use real Profile signed drafts and encrypted Store checkpoints, Envelope
opening and Guard matching, on native and actual Wasm. Public deterministic test
issuer/device keys do not establish production G3, Mesh or end-to-end evidence.
