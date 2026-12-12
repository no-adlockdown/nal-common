use common_crypto::*;
use common_proto::*;
use ed25519_dalek::SigningKey;
use prost::Message;
use std::{fs, path::PathBuf};
fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testvectors")
}
fn keys() -> (SigningKey, SigningKey) {
    (
        SigningKey::from_bytes(&[1; 32]),
        SigningKey::from_bytes(&[2; 32]),
    )
}
fn envelope(usage: PayloadType) -> SignedEnvelope {
    let (root, online) = keys();
    let cert = certify(
        &root,
        &KeyCert {
            key_id: "fixture".into(),
            public_key: online.verifying_key().to_bytes().to_vec(),
            usages: vec![usage as i32],
            not_before: 50,
            not_after: 300,
        },
    );
    let bundle = Bundle::decode(
        fs::read(dir().join("compiler/bundle.bin"))
            .unwrap()
            .as_slice(),
    )
    .unwrap();
    sign_bundle(&online, &cert, &bundle)
}
#[test]
fn envelope_vectors() {
    let root = keys().0.verifying_key();
    let mut invalid = envelope(PayloadType::Bundle);
    invalid.payload[0] ^= 1;
    for (file, env, expected) in [
        ("valid.bin", envelope(PayloadType::Bundle), None),
        ("tampered.bin", invalid, Some(Error::Signature)),
        (
            "wrong-usage.bin",
            envelope(PayloadType::Grant),
            Some(Error::Usage),
        ),
    ] {
        let path = dir().join("envelope").join(file);
        assert_eq!(env.encode_to_vec(), fs::read(path).unwrap());
        assert_eq!(
            verify_bundle(
                &env,
                &Trust {
                    roots: &[root],
                    revoked_key_ids: &[],
                    trusted_unix_seconds: 150
                },
                "lab",
                6
            )
            .err(),
            expected
        );
    }
}
#[test]
fn trust_boundaries() {
    let roots = [keys().0.verifying_key()];
    let env = envelope(PayloadType::Bundle);
    let mut trust = Trust {
        roots: &roots,
        revoked_key_ids: &[],
        trusted_unix_seconds: 150,
    };
    assert_eq!(verify_bundle(&env, &trust, "lab", 7), Err(Error::Rollback));
    assert_eq!(
        verify_bundle(&env, &trust, "elsewhere", 0),
        Err(Error::Target)
    );
    for now in [49, 99, 201, 301] {
        trust.trusted_unix_seconds = now;
        assert_eq!(verify_bundle(&env, &trust, "lab", 0), Err(Error::Time));
    }
    trust.trusted_unix_seconds = 150;
    let ids = ["fixture".into()];
    trust.revoked_key_ids = &ids;
    assert_eq!(verify_bundle(&env, &trust, "lab", 0), Err(Error::Usage));
    trust.revoked_key_ids = &[];
    let mut bad = env.clone();
    bad.key_cert.pop();
    assert!(verify_bundle(&bad, &trust, "lab", 0).is_err());
    let mut bad = env.clone();
    bad.r#type = PayloadType::Grant as i32;
    assert!(verify_bundle(&bad, &trust, "lab", 0).is_err());
    trust.roots = &[];
    assert_eq!(verify_bundle(&env, &trust, "lab", 0), Err(Error::Signature));
}
#[test]
fn chain_commits_to_previous_batch() {
    let mut batch = EventBatch {
        first_seq: 1,
        events: vec![],
        prev_hash: vec![0; 32],
        batch_hash: vec![],
    };
    let first = batch_digest(&batch);
    batch.batch_hash = first.to_vec();
    assert_eq!(first, batch_digest(&batch));
    batch.prev_hash = first.to_vec();
    assert_ne!(first, batch_digest(&batch));
}
#[test]
fn heartbeat_challenge_is_bound_to_host_and_usage() {
    let (root, key) = keys();
    let cert = certify(
        &root,
        &KeyCert {
            key_id: "time".into(),
            public_key: key.verifying_key().to_bytes().to_vec(),
            usages: vec![PayloadType::TimeToken as i32],
            not_before: 100,
            not_after: 300,
        },
    );
    let t = TimeToken {
        host_id: "workstation".into(),
        server_time: 150,
        nonce: vec![42; 32],
        expires_at: 180,
    };
    let e = sign_time_token(&key, &cert, &t);
    let trust = Trust {
        roots: &[root.verifying_key()],
        revoked_key_ids: &[],
        trusted_unix_seconds: 150,
    };
    assert_eq!(
        verify_time_token(&e, &trust, "workstation", &t.nonce),
        Ok(t.clone())
    );
    assert_eq!(
        verify_time_token(&e, &trust, "workstation", &[0; 32]),
        Err(Error::Target)
    );
    assert_eq!(
        verify_time_token(&e, &trust, "other", &t.nonce),
        Err(Error::Target)
    );
    assert!(verify_bundle(&e, &trust, "workstation", 0).is_err());
}
