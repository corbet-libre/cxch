# cxch agent notes

Work in a lane (`~/agents/scratch/lane-new <lane>`); never edit `~/agents/scratch/ws`.
Run commands from the lane root (`<lane>/ws`); `<lane>` below is your lane name.

Build and test (quote the verdict line, never infer from a pipe):
- `cargo fmt -p cxch -- --check` — clean at HEAD, exit 0.
- `~/agents/scratch/cbuild <lane> test -p cxch --locked --all-targets` —
  green, exit 0 (exchange 5 `ok`; same vectors run in Chrome in CI only).
- `clippy --locked --all-targets -- -D warnings` is red at HEAD from upstream
  `ckmg` lints (unused import, dead field/method), not this crate.
  Full gate (locked deps, wasm exec, coverage) runs in CI only: `.ci/verify.sh`.

Land: `cargo fmt` in touched repos, rebase on main (never force-push),
`CMTY_PRIORITY=background ~/agents/scratch/cbuild <lane> xtask land --dry`,
then `xtask land`.

Invariants (rule -> enforcing test):
- Give-first: the requester's working key must open its own exact full profile;
  a foreign key fails with `GiveFirst`
  -> `working_give_first_key_opens_exact_profile_without_releasing_a_key`.
- Only the profile owner releases its current key; no cached/peer key is a
  source; custody is bound to exact publications plus nonce
  -> `sealed_give_first_uses_exact_publications_nonce_and_owner_custody`.
- Guard and contact checks run through the owners; an issuer action for another
  policy is refused with `Publication`
  -> `signed_issuer_action_cannot_select_exchange_policy`.
- Keys never travel through the Forum: `Offer` is bounded public metadata only
  (`MAX_OFFER_BYTES = 4096`, `src/lib.rs:14`), no general deserialization
  -> wire bytes contain no secret; `transcript_bounds_deadlines_and_current_pair_binding_refuse`.
- No manual approval, no durable key adoption: inspection authorizes no network
  output; repeats stay local
  -> `sealed_give_first_uses_exact_publications_nonce_and_owner_custody`.
- Rejection discloses only field names via `requester_fields()`, never rule
  values; the rejected pair retains no key
  -> `rejected_pair_retains_no_key_and_discloses_only_field_names`.
- Bounds enforced: 300 s offer ceiling (`MAX_OFFER_SECONDS`, `src/lib.rs:16`),
  zero nonce / empty fields / self-offer / revision 0 refused
  -> `transcript_bounds_deadlines_and_current_pair_binding_refuse`.
- First-party git deps follow `main` with one locked revision each in `Cargo.lock`
  (`publish=false`; LGPL-3.0-only WITH linking exception).

Pointers: `src/lib.rs`, `tests/exchange.rs`, `docs/CONTRACT.md`,
`docs/COVERAGE.md`, `.ci/verify.sh`, `webdriver.json`.
Commits: explicit paths, imperative, author per `~/agents/AGENT.md`; no AI trailers.
No registry publication, no paid operations, no mock-domain acceptance.
