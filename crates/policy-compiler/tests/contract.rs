use common_policy::*;
use policy_compiler::*;
use prost::Message;
use std::{fs, path::PathBuf};

fn directory() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testvectors/compiler")
}
fn policy() -> Policy {
    serde_json::from_slice(&fs::read(directory().join("policy.json")).unwrap()).unwrap()
}
fn compile(p: Policy) -> Result<Compiled, String> {
    compile_audit(p, "lab", 7, 100, 200, &[])
}
#[test]
fn deterministic_artifacts() {
    let p = policy();
    let b = compile(p.clone()).unwrap().bundle;
    let mut reversed = p;
    reversed.rules.reverse();
    assert_eq!(b, compile(reversed).unwrap().bundle);
    for (file, data) in [
        ("bundle.bin", b.encode_to_vec()),
        ("wdac.base.xml", b.wdac_base_xml),
        ("wdac.supp.apps.xml", b.wdac_supplemental_xml[0].clone()),
        ("applocker.xml", b.applocker_xml),
    ] {
        let path = directory().join(file);
        assert_eq!(data, fs::read(path).unwrap(), "{file}");
    }
}
#[test]
fn conflicting_global_deny() {
    let mut p = policy();
    p.rules[1].matcher = p.rules[0].matcher.clone();
    assert!(compile(p).err().unwrap().contains("shadowed"));
}
#[test]
fn invalid_scope_and_writable_path() {
    let mut p = policy();
    p.rules[0].scope = None;
    assert!(compile(p).is_err());
    let mut p = policy();
    p.rules[0].matcher = Some(Matcher {
        value: Some(matcher::Value::Path("%OSDRIVE%\\Temp\\app.exe".into())),
    });
    assert!(compile(p).is_err());
}
#[test]
fn publisher_projection_and_marker() {
    let mut p = policy();
    p.rules.truncate(1);
    p.rules[0].matcher = Some(Matcher {
        value: Some(matcher::Value::Publisher(Publisher {
            ca_tbs_hash: vec![3; 32],
            leaf_cn: "Example".into(),
            publisher_dn: "CN=Example".into(),
            product: Some("Editor".into()),
            original_filename: Some("edit.exe".into()),
            min_version: Some("1.0.0.0".into()),
            max_version: Some("2.0.0.0".into()),
        })),
    });
    p.rules[0].action = Some(rule::Action::Elevate(Elevate {
        template_id: "editor".into(),
        ..Default::default()
    }));
    let result = compile(p).unwrap();
    assert_eq!(result.warnings.len(), 1);
    let xml = String::from_utf8(result.bundle.applocker_xml).unwrap();
    assert!(xml.contains("HighSection=\"2.0.0.0\""));
    assert!(xml.contains(&format!(
        "UserOrGroupSid=\"{ELEVATED_SID}\" Action=\"Deny\""
    )));
    assert!(xml.contains(&format!(
        "UserOrGroupSid=\"{ELEVATED_SID}\" Action=\"Allow\""
    )));
}
#[test]
fn missing_device_allow_is_rejected() {
    let mut p = policy();
    let matcher = p.rules.remove(0).matcher.unwrap().value.unwrap();
    assert!(validate_ceiling(&[matcher], &[], &[]).is_err());
}
