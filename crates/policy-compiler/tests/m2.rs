use common_policy::{
    m2::{rule_v2::Selector, *},
    *,
};
use policy_compiler::*;
use sha2::{Digest, Sha256};

fn rule(n: u8, action: u32, selector: Selector) -> RuleV2 {
    RuleV2 {
        id: format!("bb8272c3-1177-488d-a7bb-713b39334b{n:02x}"),
        scope: Some(Scope {
            value: Some(scope::Value::Everyone(Empty {})),
        }),
        action,
        selector: Some(selector),
        ..Default::default()
    }
}
fn publisher(n: u8) -> Signer {
    Signer {
        publisher: Some(Publisher {
            ca_tbs_hash: vec![n; 32],
            leaf_cn: format!("Vendor {n}"),
            publisher_dn: format!("CN=Vendor {n}"),
            ..Default::default()
        }),
        attrs: Some(Attributes {
            original_filename: Some("editor.exe".into()),
            min_version: Some("1.0.0.0".into()),
            max_version: Some("3.0.0.0".into()),
            ..Default::default()
        }),
        ..Default::default()
    }
}
fn bundle() -> BundleV2 {
    BundleV2 {
        group_id: "lab".into(),
        version: 7,
        collection_modes: ["WDAC", "Exe", "Msi", "Dll", "Script"]
            .into_iter()
            .map(|col| Mode {
                collection: col.into(),
                mode: "Enforce".into(),
            })
            .collect(),
        rules: vec![
            rule(1, 1, Selector::SignerAndAttrs(publisher(1))),
            rule(2, 2, Selector::SignerAndAttrs(publisher(2))),
            rule(
                3,
                2,
                Selector::DeviceDenyAttrs(Attributes {
                    product: Some("Unsigned product".into()),
                    ..Default::default()
                }),
            ),
            rule(
                4,
                1,
                Selector::Hash(Hash {
                    authenticode_sha256: vec![4; 32],
                    file_sha256: Some(vec![5; 32]),
                    applocker_hash: Some(vec![6; 32]),
                    ..Default::default()
                }),
            ),
        ],
        ..Default::default()
    }
}
fn profile() -> CompileProfile<'static> {
    CompileProfile {
        build_profile: "lab",
        elevated_sid: "S-1-5-21-1-2-3-1001",
        protected_dirs: &[],
        verified_sid_publishers: &[],
        trusted_paths: &[],
        writable_or_staging_dirs: &[],
        base_inventory_ids: &[],
    }
}
#[test]
fn t24_xml_snapshots() {
    let b = bundle();
    let out = compile_v2(&b, &profile()).unwrap();
    for a in out {
        let Some(artifact::Source::InlineXml(bytes)) = a.source else {
            panic!("expected inline XML")
        };
        assert_eq!(a.sha256, Sha256::digest(&bytes).as_slice());
        let xml = std::str::from_utf8(&bytes).unwrap();
        match a.kind.as_str() {
            "wdac-base" => {
                assert!(xml.contains("<DeniedSigner "));
                assert!(xml.contains("ProductName=\"Unsigned product\""));
                assert!(!xml.contains("Enabled:Audit Mode"));
            }
            "wdac-supplemental" => {
                assert!(xml.contains("<AllowedSigner "));
                assert!(xml.contains("MaximumFileVersion=\"3.0.0.0\""));
                assert!(xml.contains(&"04".repeat(32)));
            }
            "applocker-Exe" => {
                assert!(xml.contains("PublisherName=\"CN=Vendor 1\""));
                assert!(xml.contains("HighSection=\"3.0.0.0\""));
                assert!(xml.contains(&"06".repeat(32)));
                assert!(xml.contains("S-1-1-0"));
                assert!(xml.contains("%WINDIR%\\Temp\\*"));
            }
            _ => continue,
        }
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testvectors/m2")
            .join(format!("{}.xml", a.kind));
        assert_eq!(std::fs::read(path).unwrap(), bytes);
    }
}
#[test]
fn base_inventory_references() {
    let b = bundle();
    let mut p = profile();
    let ids = [b.rules[0].id.clone()];
    p.base_inventory_ids = &ids;
    let out = compile_v2(&b, &p).unwrap();
    let Some(artifact::Source::InlineXml(data)) = &out[0].source else {
        panic!()
    };
    let xml = std::str::from_utf8(data).unwrap();
    for (n, reference) in [(1, "AllowedSigner"), (2, "DeniedSigner")] {
        let id = format!("ID_SIGNER_NAL_BB8272C31177488DA7BB713B39334B{n:02X}");
        for tag in [
            format!("<Signer ID=\"{id}\""),
            format!("<{reference} SignerId=\"{id}\"/>"),
            format!("<CiSigner SignerId=\"{id}\"/>"),
        ] {
            assert_eq!(xml.matches(&tag).count(), 1)
        }
    }
}
#[test]
fn t04_verified_identity_and_version() {
    let s = publisher(1);
    let mut e = Evidence {
        chain_der_hashes: vec![vec![3; 32]],
        ca_tbs: vec![1; 32],
        leaf_cn: "Vendor 1".into(),
        publisher_dn: "CN=Vendor 1".into(),
        file_version: "1.0.0.0".into(),
        attribs: s.attrs.clone(),
        ..Default::default()
    };
    assert!(matches_verified_publisher(&s, &e));
    e.file_version = "3.0.0.0".into();
    assert!(matches_verified_publisher(&s, &e));
    e.file_version = "3.0.0.1".into();
    assert!(!matches_verified_publisher(&s, &e));
    e.file_version = "1.0.0.0".into();
    e.trust_status = -1;
    assert!(!matches_verified_publisher(&s, &e));
    e.trust_status = 0;
    e.ca_tbs[0] ^= 1;
    assert!(!matches_verified_publisher(&s, &e));
}
#[test]
fn mode_mismatch_and_blob_reference() {
    let mut b = bundle();
    let p = profile();
    b.artifacts = preview_v2(&b, &p).unwrap().artifacts;
    verify_compiled_artifacts(&b, &p).unwrap();
    let digest = b.artifacts[0].sha256.clone();
    b.artifacts[0].source = Some(artifact::Source::BlobRef(digest));
    verify_compiled_artifacts(&b, &p).unwrap();
    b.collection_modes[0].mode = "Audit".into();
    assert!(verify_compiled_artifacts(&b, &p).is_err());
}
