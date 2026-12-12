use common_crypto::*;
use common_proto::{m2::*, *};
use ed25519_dalek::SigningKey;
use prost::Message;
use sha2::{Digest, Sha256};
const ID: &str = "12345678-1234-4321-8123-123456789abc";
fn cert(usage: PayloadType) -> (SigningKey, SignedKeyCert) {
    let key = SigningKey::from_bytes(&[usage as u8; 32]);
    let c = certify(
        &SigningKey::from_bytes(&[1; 32]),
        &KeyCert {
            key_id: format!("{usage:?}"),
            public_key: key.verifying_key().to_bytes().to_vec(),
            usages: vec![usage as i32],
            not_before: 1,
            not_after: 20,
        },
    );
    (key, c)
}
fn bundle() -> BundleV2 {
    BundleV2 {
        schema_major: 2,
        group_id: "lab".into(),
        host_ids: vec!["host".into()],
        version: 7,
        issued: 5,
        expires: 15,
        target_generation: 1,
        required_features: vec![1],
        recovery_manifest_digest: vec![1; 32],
        ..Default::default()
    }
}
#[test]
fn t01_t02_domain_floor_and_same_bytes_only() {
    let roots = [SigningKey::from_bytes(&[1; 32]).verifying_key()];
    let t = Trust {
        roots: &roots,
        revoked_key_ids: &[],
        trusted_unix_seconds: 10,
    };
    let target = BundleTarget {
        group: "lab",
        host: "host",
        generation: 1,
        features: &[1],
    };
    let mut floor = BundleFloor {
        highest_seen: 6,
        digest: [0; 32],
        phase: Phase::Prepared,
        min_domain: 1,
    };
    let b = bundle();
    let (k, c) = cert(PayloadType::BundleV2);
    let env = sign_bundle_v2(&k, &c, &b);
    let raw = env.encode_to_vec();
    let (v, decision) = verify_bundle_v2(&raw, &t, &target, &floor).unwrap();
    assert_eq!(decision, Disposition::Prepare);
    let (kg, cg) = cert(PayloadType::Grant);
    assert_eq!(
        verify_bundle_v2(
            &sign_bundle_v2(&kg, &cg, &b).encode_to_vec(),
            &t,
            &target,
            &floor
        )
        .unwrap_err(),
        Error::Usage
    );
    floor.highest_seen = 7;
    floor.min_domain = 2;
    floor.digest = v.raw_envelope_digest;
    assert_eq!(
        verify_bundle_v2(&raw, &t, &target, &floor).unwrap().1,
        Disposition::Resume
    );
    floor.phase = Phase::Applied;
    assert_eq!(
        verify_bundle_v2(&raw, &t, &target, &floor).unwrap().1,
        Disposition::Acknowledge
    );
    let mut different = raw.clone();
    different.extend([0x78, 1]);
    assert_eq!(SignedEnvelope::decode(different.as_slice()).unwrap(), env);
    assert_eq!(
        verify_bundle_v2(&different, &t, &target, &floor).unwrap_err(),
        Error::Rollback
    );
    assert_eq!(
        verify_legacy_at_floor(&env, &t, "lab", &floor),
        Err(Error::Rollback)
    );
    floor.highest_seen = 8;
    assert_eq!(
        verify_bundle_v2(&raw, &t, &target, &floor).unwrap_err(),
        Error::Rollback
    );
    snapshot("bundle-v2.bin", &raw);
}
#[test]
fn grant_requires_pending_facts_staging_and_explicit_flow() {
    let roots = [SigningKey::from_bytes(&[1; 32]).verifying_key()];
    let t = Trust {
        roots: &roots,
        revoked_key_ids: &[],
        trusted_unix_seconds: 10,
    };
    let obj = ObjectId {
        volume: 1,
        file_id: vec![1; 16],
    };
    let digest = common_policy::compute_argv_digest(&[]);
    let target = GrantTarget {
        host: "host",
        request_id: ID,
        user_sid: "S-1-5-18",
        full_sha256: &[1; 32],
        argv_digest: &digest,
        policy_digest: &[2; 32],
        template_id: "elev.app",
        path: r"C:\Work\a.exe",
        object: &obj,
        action: 3,
    };
    let mut g = Grant {
        grant_id: ID.into(),
        request_id: ID.into(),
        host: "host".into(),
        user_sid: target.user_sid.into(),
        full_sha256: vec![1; 32],
        argv_digest: digest.to_vec(),
        template_id: "elev.app".into(),
        policy_digest: vec![2; 32],
        nbf: 5,
        exp: 15,
        max_uses: 1,
        action: 3,
        flow: 2,
        max_duration_seconds: Some(1),
        require_staging: true,
        target_path: target.path.into(),
        target_volume_file_id: Some(obj.clone()),
    };
    let (k, c) = cert(PayloadType::Grant);
    let check = |g: &Grant| verify_grant(&sign_grant(&k, &c, g).encode_to_vec(), &t, &target);
    check(&g).unwrap();
    let ids = merged_revocations(&["Grant"], &t);
    let revoked = Trust {
        revoked_key_ids: &ids,
        ..t
    };
    assert_eq!(
        verify_grant(&sign_grant(&k, &c, &g).encode_to_vec(), &revoked, &target).unwrap_err(),
        Error::Usage
    );
    snapshot("grant.bin", &sign_grant(&k, &c, &g).encode_to_vec());
    for f in [0, 4, 5] {
        g.flow = f;
        assert_eq!(check(&g).unwrap_err(), Error::Format)
    }
    g.flow = 2;
    g.exp = 10;
    assert_eq!(check(&g).unwrap_err(), Error::Time);
    g.exp = 11;
    g.argv_digest = common_policy::compute_argv_digest(&["".into()]).to_vec();
    assert_eq!(check(&g).unwrap_err(), Error::Target);
}
#[test]
fn t24_recovery_binds_compiled_bytes_and_xml_separately() {
    let roots = [SigningKey::from_bytes(&[1; 32]).verifying_key()];
    let t = Trust {
        roots: &roots,
        revoked_key_ids: &[],
        trusted_unix_seconds: 10,
    };
    let h = |data: &[u8]| Sha256::digest(data).to_vec();
    let mut b = bundle();
    b.artifacts.push(Artifact {
        kind: "wdac-base".into(),
        policy_guid: ID.into(),
        base_guid: ID.into(),
        version_ex: 7,
        build_profile: "lab".into(),
        source: Some(artifact::Source::InlineXml(b"normal xml".to_vec())),
        sha256: h(b"normal xml"),
    });
    let mut m = RecoveryManifest {
        normal_bundle_version: 7,
        recovery_bundle_version: 8,
        host_ids: b.host_ids.clone(),
        issued: 5,
        expires: 15,
        allowed_recovery_sids: vec!["S-1-5-18".into()],
        applocker_audit_xml: b"audit xml".to_vec(),
        applocker_audit_xml_sha256: h(b"audit xml"),
        cip_bindings: vec![CipBinding {
            build_profile: "lab".into(),
            policy_guid: ID.into(),
            base_guid: ID.into(),
            normal_version_ex: 7,
            recovery_version_ex: 8,
            normal_cip_sha256: h(b"normal cip"),
            recovery_cip_sha256: h(b"recovery cip"),
            normal_xml_sha256: h(b"normal xml"),
            recovery_xml_sha256: h(b"recovery xml"),
        }],
        ..Default::default()
    };
    let (k, c) = cert(PayloadType::RecoveryManifest);
    let mut check = |m: &RecoveryManifest| {
        let raw = sign_recovery_manifest(&k, &c, m).encode_to_vec();
        b.recovery_manifest_digest = h(&raw);
        verify_recovery_manifest(&raw, &t, &b, "host")
    };
    check(&m).unwrap();
    m.cip_bindings[0].normal_xml_sha256 = h(b"normal cip");
    assert_eq!(check(&m).unwrap_err(), Error::Format);
}
fn snapshot(name: &str, data: &[u8]) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testvectors/m2")
        .join(name);
    assert_eq!(std::fs::read(path).unwrap(), data);
}

#[test]
fn cip_verification_uses_correct_version_and_byte_domain() {
    let h = |s: &[u8]| Sha256::digest(s).to_vec();
    let binding = CipBinding {
        policy_guid: ID.into(),
        base_guid: ID.into(),
        normal_version_ex: 9,
        recovery_version_ex: 10,
        normal_xml_sha256: h(b"xml"),
        recovery_xml_sha256: h(b"audit"),
        normal_cip_sha256: h(b"cip"),
        recovery_cip_sha256: h(b"recovery"),
        ..Default::default()
    };
    verify_cip_bytes(&binding, false, ID, ID, 9, b"xml", b"cip").unwrap();
    verify_cip_bytes(&binding, true, ID, ID, 10, b"audit", b"recovery").unwrap();
    assert!(verify_cip_bytes(&binding, false, ID, ID, 9, b"cip", b"xml").is_err());
    assert!(verify_cip_bytes(&binding, true, ID, ID, 9, b"audit", b"recovery").is_err());
}

fn revocation_set(ids: &[&str]) -> RevocationSet {
    RevocationSet {
        epoch: 7,
        issued_at_unix: 5,
        expires_at_unix: 30,
        revoked_key_ids: ids.iter().map(|s| s.to_string()).collect(),
    }
}

fn merged_revocations(ids: &[&str], t: &Trust) -> Vec<String> {
    let root = SigningKey::from_bytes(&[1; 32]);
    let signed = sign_revocation_set(&root, &revocation_set(ids)).unwrap();
    verify_revocation_set(
        &root.verifying_key(),
        &signed.raw_payload,
        &signed.signature,
        t.trusted_unix_seconds as u64,
        0,
        None,
    )
    .unwrap()
    .merged_key_ids(t)
}

#[test]
fn root_only_revocations_pin_raw_payload_at_floor() {
    use ed25519_dalek::Signer;
    let root = SigningKey::from_bytes(&[1; 32]);
    let set = revocation_set(&["Grant"]);
    let signed = sign_revocation_set(&root, &set).unwrap();
    let verify = |s: &SignedRevocationSet, now, floor, digest: Option<[u8; 32]>| {
        verify_revocation_set(
            &root.verifying_key(),
            &s.raw_payload,
            &s.signature,
            now,
            floor,
            digest.as_ref(),
        )
    };
    let v = verify(&signed, 5, 0, None).unwrap();
    assert_eq!(v.epoch(), 7);
    let pin = Some(v.digest());
    verify(&signed, 29, 7, pin).unwrap();
    for (now, floor, digest, error) in [
        (30, 0, None, Error::Time),
        (4, 0, None, Error::Time),
        (5, 8, pin, Error::Rollback),
        (5, 7, None, Error::Rollback),
    ] {
        assert_eq!(verify(&signed, now, floor, digest).unwrap_err(), error);
    }
    let usage_key = cert(PayloadType::Grant).0;
    let forged = sign_revocation_set(&usage_key, &set).unwrap();
    assert_eq!(verify(&forged, 5, 0, None).unwrap_err(), Error::Signature);
    // Same decoded value, different signed bytes (unrecognized protobuf tag).
    let mut changed = signed.clone();
    changed.raw_payload.extend([0x78, 1]);
    let msg = [b"NAL/1/\x00\x0a\x00".as_slice(), &changed.raw_payload].concat();
    changed.signature = root.sign(&msg).to_bytes().to_vec();
    assert_eq!(verify(&changed, 5, 7, pin).unwrap_err(), Error::Rollback);
    for ids in [vec!["a"; 2], vec![""], vec![" key"], vec!["non/ascii"]] {
        assert_eq!(
            sign_revocation_set(&root, &revocation_set(&ids)).unwrap_err(),
            Error::Format
        );
    }
    let mut invalid = set;
    invalid.epoch = 0;
    assert_eq!(
        sign_revocation_set(&root, &invalid).unwrap_err(),
        Error::Format
    );
}

#[test]
fn independent_recovery_requires_pinned_bundle_and_live_armed_audit_kit() {
    let roots = [SigningKey::from_bytes(&[1; 32]).verifying_key()];
    let t = Trust {
        roots: &roots,
        revoked_key_ids: &[],
        trusted_unix_seconds: 15,
    };
    let target = BundleTarget {
        group: "lab",
        host: "host",
        generation: 1,
        features: &[1],
    };
    let xml = format!(
        r#"<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy"><PolicyID>{{{ID}}}</PolicyID><BasePolicyID>{{{ID}}}</BasePolicyID><VersionEx>0.0.0.8</VersionEx><Rules><Rule><Option>Enabled:Audit Mode</Option></Rule></Rules></SiPolicy>"#
    );
    let image = RecoveryImage {
        policy_guid: ID,
        normal_xml: b"normal XML",
        normal_cip: b"normal CIP",
        recovery_xml: xml.as_bytes(),
        recovery_cip: b"audit CIP",
    };
    let inputs = RecoveryInputs {
        arm_nonce: &[2; 32],
        caller_sids: &["S-1-5-18"],
        build_profile: "lab",
        images: std::slice::from_ref(&image),
    };
    let hash = |data: &[u8]| Sha256::digest(data).to_vec();
    let apps = format!(
        "<AppLockerPolicy>{}</AppLockerPolicy>",
        ["Exe", "Dll", "Script", "Msi", "Appx"]
            .map(|c| format!(r#"<RuleCollection Type="{c}" EnforcementMode="AuditOnly"/>"#))
            .join("")
    )
    .into_bytes();
    let m = RecoveryManifest {
        normal_bundle_version: 7,
        recovery_bundle_version: 8,
        host_ids: vec!["host".into()],
        issued: 10,
        expires: 20,
        allowed_recovery_sids: vec!["S-1-5-18".into()],
        arm_nonce: vec![2; 32],
        applocker_audit_xml_sha256: hash(&apps),
        applocker_audit_xml: apps,
        cip_bindings: vec![CipBinding {
            policy_guid: ID.into(),
            base_guid: ID.into(),
            build_profile: "lab".into(),
            normal_version_ex: 7,
            recovery_version_ex: 8,
            normal_cip_sha256: hash(image.normal_cip),
            normal_xml_sha256: hash(image.normal_xml),
            recovery_cip_sha256: hash(image.recovery_cip),
            recovery_xml_sha256: hash(image.recovery_xml),
        }],
        ..Default::default()
    };
    let (mk, mc) = cert(PayloadType::RecoveryManifest);
    let raw_manifest = sign_recovery_manifest(&mk, &mc, &m).encode_to_vec();
    let mut b = bundle();
    b.recovery_manifest_digest = hash(&raw_manifest);
    b.artifacts.push(Artifact {
        kind: "wdac-base".into(),
        policy_guid: ID.into(),
        base_guid: ID.into(),
        build_profile: "lab".into(),
        version_ex: 7,
        source: Some(artifact::Source::InlineXml(image.normal_xml.to_vec())),
        sha256: hash(image.normal_xml),
    });
    let (bk, bc) = cert(PayloadType::BundleV2);
    let raw = sign_bundle_v2(&bk, &bc, &b).encode_to_vec();
    let floor = BundleFloor {
        highest_seen: 7,
        min_domain: 2,
        phase: Phase::Applied,
        digest: Sha256::digest(&raw).into(),
    };
    assert_eq!(
        verify_bundle_v2(&raw, &t, &target, &floor).unwrap_err(),
        Error::Time
    );
    let check = |t: &Trust, target: &BundleTarget, f: &BundleFloor, i: &RecoveryInputs| {
        verify_recovery_kit_for_break_glass(&raw, &raw_manifest, t, target, f, i)
    };
    check(&t, &target, &floor, &inputs).unwrap();
    assert_eq!(
        check(
            &Trust {
                trusted_unix_seconds: 20,
                ..t
            },
            &target,
            &floor,
            &inputs
        )
        .unwrap_err(),
        Error::Time
    );
    for key in ["BundleV2", "RecoveryManifest"] {
        let ids = merged_revocations(&[key], &t);
        assert_eq!(
            check(
                &Trust {
                    revoked_key_ids: &ids,
                    ..t
                },
                &target,
                &floor,
                &inputs
            )
            .unwrap_err(),
            Error::Usage
        );
    }
    assert_eq!(
        check(
            &t,
            &BundleTarget {
                host: "other",
                ..target
            },
            &floor,
            &inputs
        )
        .unwrap_err(),
        Error::Target
    );
    assert_eq!(
        check(
            &t,
            &target,
            &BundleFloor {
                digest: [0; 32],
                ..floor
            },
            &inputs
        )
        .unwrap_err(),
        Error::Rollback
    );
    for bad in [
        RecoveryInputs {
            arm_nonce: &[3; 32],
            ..inputs
        },
        RecoveryInputs {
            caller_sids: &[],
            ..inputs
        },
    ] {
        assert_eq!(check(&t, &target, &floor, &bad).unwrap_err(), Error::Target);
    }
    let bad = RecoveryImage {
        recovery_cip: b"altered",
        ..image
    };
    assert_eq!(
        check(
            &t,
            &target,
            &floor,
            &RecoveryInputs {
                images: &[bad],
                ..inputs
            }
        )
        .unwrap_err(),
        Error::Format
    );
}
