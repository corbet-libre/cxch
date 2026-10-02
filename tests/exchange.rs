//! Real issuer/device signatures, Profile preparation, encrypted checkpoint and
//! Guard matching. Test signing custody is not production G3 or forum evidence.
use ckmg::{
    SystemEntropy,
    passkey::{PrfOutput, store_cipher},
};
use cpfl::{DeviceSigner, Draft, PortableCodec};
use csgn::{Kind, SecretKey, Signer};
use csrh::{Input, Verification, recheck};
use cxch::{Error, Offer, inspect};
use ed25519_dalek::{Digest, Sha512, Signer as _, SigningKey};
use serde_json::json;

#[cfg(target_arch = "wasm32")]
wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);
macro_rules! shared {
    ($name:ident, $body:block) => {
        #[cfg(not(target_arch="wasm32"))]
        #[test]
        fn $name() { futures_executor::block_on(async $body); }
        #[cfg(target_arch="wasm32")]
        #[wasm_bindgen_test::wasm_bindgen_test]
        async fn $name() $body
    };
}
struct Device(SigningKey);
impl DeviceSigner for Device {
    fn public_key(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }
    fn hpke_public_key(&self) -> Result<[u8; 32], cpfl::Error> {
        Ok(self.0.verifying_key().to_montgomery().to_bytes())
    }
    fn sign(&mut self, bytes: &[u8]) -> Result<[u8; 64], cpfl::Error> {
        Ok(self.0.sign(bytes).to_bytes())
    }
}
fn clean(_: &str) -> cshm::ContactCheck {
    cshm::ContactCheck::Clear
}
fn schema() -> cshm::Schema {
    serde_json::from_value(json!({
    "community":"garden","version":1,
    "public":[{"id":"age","label":"Age","kind":{"type":"integer","min":18,"max":120},"required":true,"filterable":true,"change_preset":"stable","no_contact_details":false}],
    "private":[{"id":"secret","label":"Secret","kind":{"type":"yes_no"},"required":true,"filterable":false,"change_preset":"occasional","no_contact_details":false}]
})).unwrap()
}
struct Fixture {
    hpke: [u8; 32],
    device: [u8; 32],
    member: String,
    wrapped: Vec<u8>,
    wire: Vec<u8>,
    keys: csgn::KeyRing,
    settings: Vec<u8>,
    schema: Vec<u8>,
    revocations: Vec<u8>,
}
impl Fixture {
    async fn new(member: &str, age: u64, rules: Vec<cgrd::Rule>) -> Self {
        let mut device = Device(SigningKey::from_bytes(&[age as u8; 32]));
        let mut draft = Draft::new(
            member.into(),
            cshm::Profile {
                community: "garden".into(),
                schema_version: 1,
                public: [("age".into(), json!(age))].into(),
                private: [("secret".into(), json!(true))].into(),
            },
        )
        .unwrap();
        draft.set_rules(rules).unwrap();
        let pins = draft
            .prepare_pins(&schema(), &clean, &mut SystemEntropy)
            .unwrap();
        let mut issuer =
            Signer::new("garden", SecretKey::from_seed(&mut [11; 32]), 1000, 10000).unwrap();
        let credential = cgrd::Credential {
            community: "garden".into(),
            member: member.into(),
            handle: "mountain".into(),
            schema_version: 1,
            policy_epoch: 2,
            gates: vec![],
            pins,
            devices: vec![device.public_key()],
        };
        let mut sign = |kind, value: serde_json::Value| {
            issuer
                .sign(kind, &serde_json::to_vec(&value).unwrap(), 1000, 2000)
                .unwrap()
        };
        let credential = sign(Kind::Credential, serde_json::to_value(credential).unwrap());
        let signed_schema = sign(
            Kind::SchemaSnapshot,
            json!({"community":"garden","revision":1,"policy_epoch":2,"content":schema()}),
        );
        let settings = sign(
            Kind::SettingsSnapshot,
            json!({"community":"garden","revision":1,"policy_epoch":2,"content":{"action/admission":{"all_of":[],"any_of":[],"k_of_n":null,"maximum_proof_age":null,"membership":["admitted"]}}}),
        );
        let revocations = sign(
            Kind::RevocationListSnapshot,
            json!({"community":"garden","revision":1,"policy_epoch":2,"content":{"members":[],"devices":[]}}),
        );
        let mut fixture = Self {
            hpke: Sha512::digest(device.0.as_bytes())[..32]
                .try_into()
                .unwrap(),
            device: device.public_key(),
            member: member.into(),
            wrapped: vec![],
            wire: vec![],
            keys: issuer.key_ring().clone(),
            schema: signed_schema,
            settings,
            revocations,
        };
        let cipher = store_cipher(&PrfOutput::from_bytes(&[3; 32]).unwrap(), "garden").unwrap();
        let mut store = cwst::Store::create(cwst::backend::Memory::new(), &cipher, "garden")
            .await
            .unwrap();
        draft
            .prepare_publication(
                &credential,
                &fixture.policy(),
                &fixture.schema,
                1,
                1,
                vec![1],
                0,
                &mut device,
                &fixture.custody(),
                &PortableCodec,
                &clean,
            )
            .unwrap()
            .commit_publication(
                &mut store,
                cpfl::Validation {
                    policy: fixture.policy(),
                    signed_schema: &fixture.schema,
                    contact: &clean,
                },
                [1; 32],
                vec![],
            )
            .await
            .unwrap();
        fixture.wire = store.load_pending().unwrap()[0].bytes.clone();
        fixture.wrapped = store
            .read("profile.keys", &1u64.to_be_bytes())
            .unwrap()
            .unwrap()
            .to_vec();
        fixture
    }
    fn custody(&self) -> cnvl::Custodian<'_> {
        cnvl::Custodian::from_keys(&self.hpke, &[44; 32], "garden", &self.member, self.device)
            .unwrap()
    }
    fn key(&self) -> cnvl::ReadKey<'_> {
        let publication = cpfl::Publication::from_bytes(&self.wire).unwrap();
        let verified =
            cpfl::verify_publication(&publication, &self.policy(), &self.schema, 1, &clean)
                .unwrap();
        self.custody()
            .restore(
                verified.context(),
                &cnvl::WrappedReadKey::from_bytes(&self.wrapped).unwrap(),
            )
            .unwrap()
    }
    fn policy(&self) -> cgrd::PublishedPolicy<'_> {
        cgrd::PublishedPolicy {
            policy: cgrd::Policy {
                community: "garden",
                keys: &self.keys,
                now: 1100,
                minimum_epoch: 2,
                minimum_settings_revision: 1,
                minimum_schema_revision: 1,
                maximum_snapshot_age: 300,
                settings: &self.settings,
            },
            revocations: &self.revocations,
            minimum_revocations_revision: 1,
            action: "admission",
        }
    }
    fn input<'a>(&'a self, member: &'a str) -> Input<'a> {
        Input {
            member,
            minimum_revision: 1,
            bytes: &self.wire,
        }
    }
}
fn range(min: &str, max: &str) -> cgrd::Rule {
    cgrd::Rule::NumberRange {
        field: "age".into(),
        min: min.into(),
        max: max.into(),
    }
}
shared!(
    working_give_first_key_opens_exact_profile_without_releasing_a_key,
    {
        let alice = Fixture::new("alice", 34, vec![range("40", "60")]).await;
        let bob = Fixture::new("bob", 50, vec![range("30", "40")]).await;
        let policy = alice.policy();
        let verification = Verification {
            policy: &policy,
            signed_schema: &alice.schema,
        };
        let pair = recheck(
            alice.input("alice"),
            bob.input("bob"),
            &verification,
            &clean,
        )
        .unwrap();
        let offer = Offer::new(&pair, [7; 32], 1100, 1200).unwrap();
        assert_eq!(offer.nonce(), [7; 32]);
        let wire = offer.to_bytes();
        assert!(!std::str::from_utf8(&wire).unwrap().contains("secret"));
        let received = Offer::from_bytes(&wire, 1100).unwrap();
        let inspected = inspect(
            &received,
            alice.input("alice"),
            bob.input("bob"),
            &verification,
            alice.key(),
            &clean,
        )
        .unwrap();
        assert!(inspected.decision().is_match());
        assert_eq!(inspected.requester_profile().private["secret"], json!(true));
        assert!(matches!(
            inspect(
                &received,
                alice.input("alice"),
                bob.input("bob"),
                &verification,
                bob.key(),
                &clean
            ),
            Err(Error::GiveFirst)
        ));
    }
);
shared!(
    rejected_pair_retains_no_key_and_discloses_only_field_names,
    {
        let alice = Fixture::new("alice", 34, vec![]).await;
        let bob = Fixture::new("bob", 50, vec![range("40", "60")]).await;
        let policy = alice.policy();
        let verification = Verification {
            policy: &policy,
            signed_schema: &alice.schema,
        };
        let pair = recheck(
            alice.input("alice"),
            bob.input("bob"),
            &verification,
            &clean,
        )
        .unwrap();
        let offer = Offer::new(&pair, [7; 32], 1100, 1200).unwrap();
        let inspected = inspect(
            &offer,
            alice.input("alice"),
            bob.input("bob"),
            &verification,
            alice.key(),
            &clean,
        )
        .unwrap();
        assert!(!inspected.decision().is_match());
        assert_eq!(inspected.decision().requester_fields(), ["age"]);
    }
);
shared!(
    transcript_bounds_deadlines_and_current_pair_binding_refuse,
    {
        let alice = Fixture::new("alice", 34, vec![]).await;
        let bob = Fixture::new("bob", 50, vec![]).await;
        let policy = alice.policy();
        let verification = Verification {
            policy: &policy,
            signed_schema: &alice.schema,
        };
        let pair = recheck(
            alice.input("alice"),
            bob.input("bob"),
            &verification,
            &clean,
        )
        .unwrap();
        for deadline in [1100, 1099, 1101 + cxch::MAX_OFFER_SECONDS] {
            assert!(matches!(
                Offer::new(&pair, [7; 32], 1100, deadline),
                Err(Error::Expired)
            ));
        }
        assert!(matches!(
            Offer::new(&pair, [0; 32], 1100, 1200),
            Err(Error::Binding)
        ));
        let offer = Offer::new(&pair, [7; 32], 1100, 1200).unwrap();
        let wire = offer.to_bytes();
        for bytes in [b"{".to_vec(), vec![0; cxch::MAX_OFFER_BYTES + 1]] {
            assert!(matches!(
                Offer::from_bytes(&bytes, 1100),
                Err(Error::Invalid)
            ));
        }
        assert!(matches!(
            Offer::from_bytes(&wire, 1200),
            Err(Error::Expired)
        ));
        let mut expired = alice.policy();
        expired.policy.now = 1200;
        assert!(matches!(
            inspect(
                &offer,
                alice.input("alice"),
                bob.input("bob"),
                &Verification {
                    policy: &expired,
                    signed_schema: &alice.schema
                },
                alice.key(),
                &clean
            ),
            Err(Error::Expired)
        ));
        for field in ["community", "requester", "owner"] {
            for value in ["".to_owned(), "x".repeat(257)] {
                let mut body: serde_json::Value = serde_json::from_slice(&wire).unwrap();
                body[field] = json!(value);
                assert!(matches!(
                    Offer::from_bytes(&serde_json::to_vec(&body).unwrap(), 1100),
                    Err(Error::Binding)
                ));
            }
        }
        for (field, value) in [
            ("version", json!(2)),
            ("owner", json!("alice")),
            ("requester_revision", json!(0)),
            ("owner_revision", json!(0)),
        ] {
            let mut body: serde_json::Value = serde_json::from_slice(&wire).unwrap();
            body[field] = value;
            assert!(matches!(
                Offer::from_bytes(&serde_json::to_vec(&body).unwrap(), 1100),
                Err(Error::Binding)
            ));
        }
        for (field, value) in [
            ("community", json!("other")),
            ("requester", json!("different")),
            ("owner", json!("different")),
            ("requester_revision", json!(2)),
            ("owner_revision", json!(2)),
            ("requester_public", json!(vec![0u8; 32])),
            ("requester_encrypted", json!(vec![0u8; 32])),
            ("owner_public", json!(vec![0u8; 32])),
            ("owner_encrypted", json!(vec![0u8; 32])),
        ] {
            let mut body: serde_json::Value = serde_json::from_slice(&wire).unwrap();
            body[field] = value;
            let altered = Offer::from_bytes(&serde_json::to_vec(&body).unwrap(), 1100).unwrap();
            assert!(matches!(
                inspect(
                    &altered,
                    alice.input("alice"),
                    bob.input("bob"),
                    &verification,
                    alice.key(),
                    &clean
                ),
                Err(Error::Binding)
            ));
        }
        let malformed = Input {
            member: "alice",
            minimum_revision: 1,
            bytes: b"{",
        };
        assert!(matches!(
            inspect(
                &offer,
                malformed,
                bob.input("bob"),
                &verification,
                alice.key(),
                &clean
            ),
            Err(Error::Publication)
        ));
        let repeated = std::str::from_utf8(&wire)
            .unwrap()
            .replacen('{', "{\"version\":1,", 1);
        assert!(matches!(
            Offer::from_bytes(repeated.as_bytes(), 1100),
            Err(Error::Invalid)
        ));
    }
);

// Link maintained profiling support only into the instrumented test binary.
#[cfg(all(target_arch = "wasm32", owned_browser_coverage))]
#[wasm_bindgen_test::wasm_bindgen_test]
fn profiling_runtime_is_linked() {
    let _ = browser_coverage_runtime::__owned_test_module_signature();
}
