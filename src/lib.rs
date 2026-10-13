//! Give-first private-profile inspection. Envelope and Profile own cryptography,
//! parsing and Guard admission; this crate binds the two current publications.
//! Inspection alone grants neither live peer authority nor durable key release.
use serde::{Deserialize, Serialize};

/// Maximum public offer transcript bytes, before parsing.
pub const MAX_OFFER_BYTES: usize = 4096;
/// Technical ceiling for one pending offer; runtime policy may be stricter.
pub const MAX_OFFER_SECONDS: u64 = 300;

/// Coarse local refusal, with no profile values or key material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Malformed, ambiguous or overlarge wire transcript.
    Invalid,
    /// Deadline elapsed or exceeds the bounded pending window.
    Expired,
    /// Identity, revision, digest or nonce does not bind the expected pair.
    Binding,
    /// Current public signatures, rules or policy cannot be verified.
    Publication,
    /// The offered key does not open the exact signed current full profile.
    GiveFirst,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    version: u8,
    community: String,
    requester: String,
    owner: String,
    requester_revision: u64,
    owner_revision: u64,
    requester_public: [u8; 32],
    requester_encrypted: [u8; 32],
    owner_public: [u8; 32],
    owner_encrypted: [u8; 32],
    nonce: [u8; 32],
    deadline: u64,
}

/// Public binding transcript; profile keys are carried separately inside the
/// authenticated peer encryption owned by Mesh/Vault, never through the Forum.
/// Only the bounded decoder is public; general Deserialize is intentionally absent.
pub struct Offer(Wire);
impl Offer {
    /// Prepare metadata for an owner pair already rechecked locally. The nonce
    /// must come from runtime CSPRNG custody and be journalled before sending.
    pub fn new(
        pair: &csrh::CheckedPair,
        nonce: [u8; 32],
        now: u64,
        deadline: u64,
    ) -> Result<Self, Error> {
        let requester = pair.requester().transcript();
        let owner = pair.owner().transcript();
        let offer = Self(Wire {
            version: 1,
            community: requester.community.clone(),
            requester: requester.member.clone(),
            owner: owner.member.clone(),
            requester_revision: requester.revision,
            owner_revision: owner.revision,
            requester_public: requester.public_digest,
            requester_encrypted: requester.encrypted_digest,
            owner_public: owner.public_digest,
            owner_encrypted: owner.encrypted_digest,
            nonce,
            deadline,
        });
        offer.validate(now)?;
        Ok(offer)
    }
    /// Bound serialized bytes before accepting untrusted data. No key is decoded here.
    pub fn from_bytes(bytes: &[u8], now: u64) -> Result<Self, Error> {
        if bytes.len() > MAX_OFFER_BYTES {
            return Err(Error::Invalid);
        }
        let offer = Self(serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?);
        offer.validate(now)?;
        Ok(offer)
    }
    /// Encode only public binding metadata, not a key-release authorization.
    pub fn to_bytes(&self) -> Vec<u8> {
        // Wire contains only strings, integer scalars and fixed byte arrays;
        // JSON serialization has no data-dependent failure for these types.
        serde_json::to_vec(&self.0).expect("offer wire has only total JSON primitives")
    }
    /// Replay identifier for the common encrypted checkpoint. Merely inspecting
    /// an offer does not record it as accepted or permit external output.
    pub fn nonce(&self) -> [u8; 32] {
        self.0.nonce
    }
    fn validate(&self, now: u64) -> Result<(), Error> {
        let w = &self.0;
        if w.version != 1
            || w.community.is_empty()
            || w.community.len() > 256
            || w.requester.is_empty()
            || w.requester.len() > 256
            || w.owner.is_empty()
            || w.owner.len() > 256
            || w.requester == w.owner
            || w.requester_revision == 0
            || w.owner_revision == 0
            || w.nonce == [0; 32]
        {
            return Err(Error::Binding);
        }
        if w.deadline <= now || w.deadline - now > MAX_OFFER_SECONDS {
            return Err(Error::Expired);
        }
        Ok(())
    }
    fn matches(&self, pair: &csrh::CheckedPair) -> bool {
        let a = pair.requester().transcript();
        let b = pair.owner().transcript();
        let w = &self.0;
        // CheckedPair has no public constructor: Search has already verified
        // both publications against the same community policy.
        w.community == a.community
            && w.requester == a.member
            && w.owner == b.member
            && w.requester_revision == a.revision
            && w.owner_revision == b.revision
            && w.requester_public == a.public_digest
            && w.requester_encrypted == a.encrypted_digest
            && w.owner_public == b.public_digest
            && w.owner_encrypted == b.encrypted_digest
    }
}

/// Private local look-back plus Guard decision. No serializer, cached peer key,
/// transport, release constructor or public acceptance capability is exposed.
pub struct Inspection {
    profile: cshm::Profile,
    pair: csrh::CheckedPair,
}
impl Inspection {
    /// Local owner look-back after real decryption and complete signed validation.
    pub fn requester_profile(&self) -> &cshm::Profile {
        &self.profile
    }
    /// Local decision, including owner reasons. Remote rejection uses only the
    /// Guard-owned requester_fields() projection, with a generic block refusal.
    pub fn decision(&self) -> &cgrd::MatchResult {
        self.pair.decision()
    }
}

/// Verify the current public pair and prove the requester gave a working key to
/// its exact full profile first. The key is consumed and dropped on every path;
/// rejected give-first keys are not retained. Live Contacts, G3, authenticated
/// peer context and durable candidate acceptance remain separate prerequisites
/// before any outgoing key or accept/reject notice may be released.
pub fn inspect(
    offer: &Offer,
    requester: csrh::Input<'_>,
    owner: csrh::Input<'_>,
    verification: &csrh::Verification<'_>,
    offered_key: cnvl::ReadKey,
    contact: &impl Fn(&str) -> cshm::ContactCheck,
) -> Result<Inspection, Error> {
    offer.validate(verification.policy.policy.now)?;
    let bytes = requester.bytes;
    let pair =
        csrh::recheck(requester, owner, verification, contact).map_err(|_| Error::Publication)?;
    if !offer.matches(&pair) {
        return Err(Error::Binding);
    }
    // Search verified these same immutable bytes through Profile's bounded
    // decoder above. No unchecked or independently reconstructed data enters.
    let publication = cpfl::Publication::from_bytes(bytes)
        .expect("Search just verified these immutable publication bytes");
    inspect_opened(pair, &publication, offered_key, verification, contact)
}

/// Authenticate a give-first capsule directly into the owner's current borrowed
/// Envelope custody, then inspect the requester's original full profile. Both
/// recipient capabilities are recreated from the exact signed publications under
/// the supplied current policy; a caller cannot substitute a bare HPKE key.
///
/// This remains local inspection: the received read key is consumed and dropped,
/// never cached or returned. No outgoing key, notification, replay acceptance,
/// Mesh authority or durable commit receipt is created here.
pub fn inspect_transfer(
    offer: &Offer,
    inputs: (csrh::Input<'_>, csrh::Input<'_>),
    verification: &csrh::Verification<'_>,
    transfer: &cnvl::KeyTransfer,
    custody: &cnvl::Custodian<'_>,
    contact: &impl Fn(&str) -> cshm::ContactCheck,
) -> Result<Inspection, Error> {
    offer.validate(verification.policy.policy.now)?;
    let (requester, owner) = inputs;
    let pair =
        csrh::recheck(requester, owner, verification, contact).map_err(|_| Error::Publication)?;
    if !offer.matches(&pair) {
        return Err(Error::Binding);
    }
    // These same immutable, bounded publications just passed Profile and Guard.
    // Keep their original bytes for Envelope's existing transcript framing.
    let requester_publication = cpfl::Publication::from_bytes(requester.bytes)
        .expect("Search just verified these immutable publication bytes");
    let owner_publication = cpfl::Publication::from_bytes(owner.bytes)
        .expect("Search just verified these immutable publication bytes");
    let requester_bundle: cgrd::Bundle =
        serde_json::from_slice(&requester_publication.public_bundle)
            .map_err(|_| Error::Publication)?;
    let owner_bundle: cgrd::Bundle =
        serde_json::from_slice(&owner_publication.public_bundle).map_err(|_| Error::Publication)?;
    let sender = cgrd::verify_recipient_with_contact(
        &requester_bundle,
        requester.member,
        verification.policy,
        verification.signed_schema,
        contact,
    )
    .map_err(|_| Error::Publication)?;
    let recipient = cgrd::verify_recipient_with_contact(
        &owner_bundle,
        owner.member,
        verification.policy,
        verification.signed_schema,
        contact,
    )
    .map_err(|_| Error::Publication)?;
    let binding = cnvl::TransferContext::new(
        requester.bytes,
        owner.bytes,
        pair.requester().transcript().revision,
        pair.owner().transcript().revision,
        offer.nonce(),
    )
    .map_err(|_| Error::Binding)?;
    let offered_key = custody
        .receive(
            transfer,
            &pair.requester().context(),
            &sender,
            &recipient,
            &binding,
        )
        .map_err(|_| Error::GiveFirst)?;
    inspect_opened(
        pair,
        &requester_publication,
        offered_key,
        verification,
        contact,
    )
}

fn inspect_opened(
    pair: csrh::CheckedPair,
    publication: &cpfl::Publication,
    offered_key: cnvl::ReadKey<'_>,
    verification: &csrh::Verification<'_>,
    contact: &impl Fn(&str) -> cshm::ContactCheck,
) -> Result<Inspection, Error> {
    let profile = cpfl::open_full(
        publication,
        pair.requester(),
        &offered_key,
        &cpfl::PortableCodec,
        verification.policy,
        verification.signed_schema,
        contact,
    )
    .map_err(|_| Error::GiveFirst)?;
    Ok(Inspection { profile, pair })
}
