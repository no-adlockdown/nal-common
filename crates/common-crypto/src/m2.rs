use super::*;
use common_policy::{
    valid_drop_template, valid_elevation_template, valid_id, valid_local_path, valid_sid,
    validate_policy_v2,
};
use common_proto::m2::*;

pub fn sign_bundle_v2(key: &SigningKey, cert: &SignedKeyCert, b: &BundleV2) -> SignedEnvelope {
    sign(key, cert, PayloadType::BundleV2, b.encode_to_vec())
}
pub fn sign_grant(key: &SigningKey, cert: &SignedKeyCert, g: &Grant) -> SignedEnvelope {
    sign(key, cert, PayloadType::Grant, g.encode_to_vec())
}
pub fn sign_recovery_manifest(
    key: &SigningKey,
    cert: &SignedKeyCert,
    m: &RecoveryManifest,
) -> SignedEnvelope {
    sign(key, cert, PayloadType::RecoveryManifest, m.encode_to_vec())
}

#[derive(Debug)]
pub struct Verified<T> {
    pub payload: T,
    pub raw_envelope_digest: [u8; 32],
}
fn verified<T: Message + Default>(
    raw: &[u8],
    t: &Trust,
    kind: PayloadType,
) -> Result<Verified<T>, Error> {
    if raw.len() > common_proto::MAX_ENVELOPE_BYTES {
        return Err(Error::Format);
    }
    let e = SignedEnvelope::decode(raw).map_err(|_| Error::Format)?;
    authenticate(&e, t, kind)?;
    Ok(Verified {
        payload: T::decode(e.payload.as_slice()).map_err(|_| Error::Format)?,
        raw_envelope_digest: Sha256::digest(raw).into(),
    })
}

/// Load this state from protected storage. Missing storage after enrollment is an error.
pub struct BundleFloor {
    pub highest_seen: u64,
    pub digest: [u8; 32],
    pub phase: Phase,
    pub min_domain: u32,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Phase {
    Prepared,
    Applying,
    Applied,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Disposition {
    Prepare,
    Resume,
    Acknowledge,
}
pub struct BundleTarget<'a> {
    pub group: &'a str,
    pub host: &'a str,
    pub generation: u64,
    pub features: &'a [u32],
}

pub fn verify_legacy_at_floor(
    env: &SignedEnvelope,
    t: &Trust,
    group: &str,
    floor: &BundleFloor,
) -> Result<Bundle, Error> {
    if floor.min_domain > 1 {
        return Err(Error::Rollback);
    }
    verify_bundle(env, t, group, floor.highest_seen)
}

pub fn verify_bundle_v2(
    raw: &[u8],
    t: &Trust,
    target: &BundleTarget,
    floor: &BundleFloor,
) -> Result<(Verified<BundleV2>, Disposition), Error> {
    check_bundle(raw, t, target, floor, BundleUse::Online)
}

enum BundleUse {
    Online,
    ArmedRecovery,
}
fn check_bundle(
    raw: &[u8],
    t: &Trust,
    target: &BundleTarget,
    floor: &BundleFloor,
    purpose: BundleUse,
) -> Result<(Verified<BundleV2>, Disposition), Error> {
    let v = verified::<BundleV2>(raw, t, PayloadType::BundleV2)?;
    let b = &v.payload;
    if floor.min_domain > 2 || b.version == 0 || b.version < floor.highest_seen {
        return Err(Error::Rollback);
    }
    if b.schema_major != 2
        || b.recovery_manifest_digest.len() != 32
        || b.required_features
            .iter()
            .any(|f| !(1..=7).contains(f) || !target.features.contains(f))
    {
        return Err(Error::Format);
    }
    if target.host.is_empty()
        || target.group.is_empty()
        || target.generation == 0
        || b.group_id != target.group
        || !b.host_ids.iter().any(|s| s == target.host)
        || b.target_generation != target.generation
    {
        return Err(Error::Target);
    }
    if b.issued >= b.expires
        || t.trusted_unix_seconds < b.issued
        || (matches!(purpose, BundleUse::Online) && t.trusted_unix_seconds >= b.expires)
    {
        return Err(Error::Time);
    }
    validate_policy_v2(b).map_err(|_| Error::Format)?;
    let mut artifacts = std::collections::HashSet::new();
    for artifact in &b.artifacts {
        let valid_kind = match artifact.kind.as_str() {
            "wdac-base" | "wdac-supplemental" => {
                valid_id(&artifact.policy_guid)
                    && valid_id(&artifact.base_guid)
                    && ((artifact.kind == "wdac-base")
                        == (artifact.policy_guid == artifact.base_guid))
            }
            "applocker-Exe" | "applocker-Msi" | "applocker-Dll" | "applocker-Script"
            | "applocker-Appx" => true,
            _ => false,
        };
        if !valid_kind
            || artifact.version_ex == 0
            || artifact.build_profile.is_empty()
            || !artifacts.insert((
                &artifact.kind,
                &artifact.build_profile,
                &artifact.policy_guid,
            ))
        {
            return Err(Error::Format);
        }
        if artifact.sha256.len() != 32
            || !match &artifact.source {
                Some(artifact::Source::InlineXml(bytes)) => {
                    !bytes.is_empty() && Sha256::digest(bytes).as_slice() == artifact.sha256
                }
                Some(artifact::Source::BlobRef(d)) => d == &artifact.sha256,
                None => false,
            }
        {
            return Err(Error::Format);
        }
    }
    let action = if b.version > floor.highest_seen {
        Disposition::Prepare
    } else if floor.min_domain != 2 || floor.digest != v.raw_envelope_digest {
        return Err(Error::Rollback);
    } else if floor.phase == Phase::Applied {
        Disposition::Acknowledge
    } else {
        Disposition::Resume
    };
    Ok((v, action))
}

/// Values from the protected pending request and current active policy.
pub struct GrantTarget<'a> {
    pub host: &'a str,
    pub request_id: &'a str,
    pub user_sid: &'a str,
    pub full_sha256: &'a [u8; 32],
    pub argv_digest: &'a [u8; 32],
    pub policy_digest: &'a [u8; 32],
    pub template_id: &'a str,
    pub path: &'a str,
    pub object: &'a ObjectId,
    pub action: u32,
}

pub fn verify_grant(raw: &[u8], t: &Trust, target: &GrantTarget) -> Result<Verified<Grant>, Error> {
    let v = verified::<Grant>(raw, t, PayloadType::Grant)?;
    let g = &v.payload;
    if !valid_id(&g.grant_id)
        || !valid_id(&g.request_id)
        || !valid_sid(&g.user_sid)
        || !valid_local_path(&g.target_path)
        || target.object.file_id.len() != 16
        || g.max_uses == 0
        || g.max_duration_seconds == Some(0)
        || !match g.action {
            3 => {
                valid_elevation_template(&g.template_id)
                    && (1..=3).contains(&g.flow)
                    && g.require_staging
            }
            4 => valid_drop_template(&g.template_id) && g.flow == 0,
            _ => false,
        }
    {
        return Err(Error::Format);
    }
    if !(g.nbf..g.exp).contains(&t.trusted_unix_seconds) {
        return Err(Error::Time);
    }
    if target.host.is_empty()
        || g.host != target.host
        || g.request_id != target.request_id
        || g.user_sid != target.user_sid
        || g.full_sha256 != target.full_sha256
        || g.argv_digest != target.argv_digest
        || g.policy_digest != target.policy_digest
        || g.template_id != target.template_id
        || g.target_path != target.path
        || g.target_volume_file_id.as_ref() != Some(target.object)
        || g.action != target.action
    {
        return Err(Error::Target);
    }
    Ok(v)
}

pub fn verify_recovery_manifest(
    raw: &[u8],
    t: &Trust,
    b: &BundleV2,
    host: &str,
) -> Result<Verified<RecoveryManifest>, Error> {
    let v = verified::<RecoveryManifest>(raw, t, PayloadType::RecoveryManifest)?;
    let m = &v.payload;
    if v.raw_envelope_digest.as_slice() != b.recovery_manifest_digest
        || host.is_empty()
        || !m.host_ids.iter().any(|s| s == host)
        || !b.host_ids.iter().any(|s| s == host)
        || m.normal_bundle_version != b.version
        || b.version.checked_add(1) != Some(m.recovery_bundle_version)
    {
        return Err(Error::Target);
    }
    if !(m.issued..m.expires).contains(&t.trusted_unix_seconds) {
        return Err(Error::Time);
    }
    if m.applocker_audit_xml.is_empty()
        || Sha256::digest(&m.applocker_audit_xml).as_slice() != m.applocker_audit_xml_sha256
        || m.remove_policy_guids.iter().any(|id| !valid_id(id))
        || m.cip_bindings.is_empty()
        || m.allowed_recovery_sids.is_empty()
        || !m.allowed_recovery_sids.iter().all(|s| valid_sid(s))
    {
        return Err(Error::Format);
    }
    let mut keys = std::collections::HashSet::new();
    for c in &m.cip_bindings {
        if !keys.insert((&c.build_profile, &c.policy_guid))
            || c.normal_version_ex.checked_add(1) != Some(c.recovery_version_ex)
            || [
                &c.normal_cip_sha256,
                &c.recovery_cip_sha256,
                &c.normal_xml_sha256,
                &c.recovery_xml_sha256,
            ]
            .iter()
            .any(|h| h.len() != 32)
            || c.recovery_cip_sha256 == c.normal_cip_sha256
            || c.recovery_xml_sha256 == c.normal_xml_sha256
            || !b.artifacts.iter().any(|a| {
                a.kind.starts_with("wdac-")
                    && a.build_profile == c.build_profile
                    && a.policy_guid == c.policy_guid
                    && a.base_guid == c.base_guid
                    && a.version_ex == c.normal_version_ex
                    && a.sha256 == c.normal_xml_sha256
            })
        {
            return Err(Error::Format);
        }
    }
    if b.artifacts
        .iter()
        .filter(|a| a.kind.starts_with("wdac-"))
        .any(|a| !keys.contains(&(&a.build_profile, &a.policy_guid)))
    {
        return Err(Error::Format);
    }
    Ok(v)
}

/// Verify a Windows conversion result and its source against a signed binding.
pub fn verify_cip_bytes(
    binding: &CipBinding,
    recovery: bool,
    policy_id: &str,
    base_id: &str,
    version_ex: u64,
    xml: &[u8],
    cip: &[u8],
) -> Result<(), Error> {
    let (v, x, c) = if recovery {
        (
            binding.recovery_version_ex,
            &binding.recovery_xml_sha256,
            &binding.recovery_cip_sha256,
        )
    } else {
        (
            binding.normal_version_ex,
            &binding.normal_xml_sha256,
            &binding.normal_cip_sha256,
        )
    };
    if binding.policy_guid != policy_id || binding.base_guid != base_id || version_ex != v {
        return Err(Error::Target);
    }
    if xml.is_empty()
        || cip.is_empty()
        || Sha256::digest(xml).as_slice() != x
        || Sha256::digest(cip).as_slice() != c
    {
        return Err(Error::Format);
    }
    Ok(())
}

pub struct RecoveryImage<'a> {
    pub policy_guid: &'a str,
    pub normal_xml: &'a [u8],
    pub normal_cip: &'a [u8],
    pub recovery_xml: &'a [u8],
    pub recovery_cip: &'a [u8],
}

/// Inputs from the protected arm record, local OS token, and cached artifacts for this build.
pub struct RecoveryInputs<'a> {
    pub arm_nonce: &'a [u8; 32],
    pub caller_sids: &'a [&'a str],
    pub build_profile: &'a str,
    pub images: &'a [RecoveryImage<'a>],
}

fn check_audit_apps(xml: &[u8]) -> Result<(), Error> {
    let doc = roxmltree::Document::parse(std::str::from_utf8(xml).map_err(|_| Error::Format)?)
        .map_err(|_| Error::Format)?;
    let root = doc.root_element();
    let mut remaining = std::collections::HashSet::from(["Exe", "Msi", "Dll", "Appx", "Script"]);
    if !root.has_tag_name("AppLockerPolicy") || root.tag_name().namespace().is_some() {
        return Err(Error::Format);
    }
    for node in root.children().filter(|n| n.is_element()) {
        if !node.has_tag_name("RuleCollection")
            || node.tag_name().namespace().is_some()
            || node.attribute("EnforcementMode") != Some("AuditOnly")
            || !remaining.remove(node.attribute("Type").ok_or(Error::Format)?)
        {
            return Err(Error::Format);
        }
    }
    if !remaining.is_empty() {
        return Err(Error::Format);
    }
    Ok(())
}

fn check_recovery_image(binding: &CipBinding, image: &RecoveryImage) -> Result<(), Error> {
    verify_cip_bytes(
        binding,
        false,
        image.policy_guid,
        &binding.base_guid,
        binding.normal_version_ex,
        image.normal_xml,
        image.normal_cip,
    )?;
    verify_cip_bytes(
        binding,
        true,
        image.policy_guid,
        &binding.base_guid,
        binding.recovery_version_ex,
        image.recovery_xml,
        image.recovery_cip,
    )?;
    const NS: &str = "urn:schemas-microsoft-com:sipolicy";
    let doc = roxmltree::Document::parse(
        std::str::from_utf8(image.recovery_xml).map_err(|_| Error::Format)?,
    )
    .map_err(|_| Error::Format)?;
    let root = doc.root_element();
    let field = |name| {
        let mut nodes = root.children().filter(|n| n.has_tag_name((NS, name)));
        let value = nodes.next().and_then(|n| n.text()).ok_or(Error::Format)?;
        if nodes.next().is_some() {
            return Err(Error::Format);
        }
        Ok(value)
    };
    let version = common_policy::version_parts(field("VersionEx")?)
        .ok_or(Error::Format)?
        .into_iter()
        .fold(0u64, |acc, part| acc << 16 | u64::from(part));
    if !root.has_tag_name((NS, "SiPolicy"))
        || version != binding.recovery_version_ex
        || !field("PolicyID")?.eq_ignore_ascii_case(&format!("{{{}}}", binding.policy_guid))
        || !field("BasePolicyID")?.eq_ignore_ascii_case(&format!("{{{}}}", binding.base_guid))
    {
        return Err(Error::Target);
    }
    if binding.policy_guid == binding.base_guid
        && !root
            .children()
            .filter(|n| n.has_tag_name((NS, "Rules")))
            .flat_map(|n| n.children())
            .filter(|n| n.has_tag_name((NS, "Rule")))
            .flat_map(|n| n.children())
            .any(|n| n.has_tag_name((NS, "Option")) && n.text() == Some("Enabled:Audit Mode"))
    {
        return Err(Error::Format);
    }
    Ok(())
}

/// Only for independent restore. Supply current revocations in trust. Atomically claim the
/// protected nonce before applying the verified recovery images, including across retries.
pub fn verify_recovery_kit_for_break_glass(
    raw_bundle: &[u8],
    raw_manifest: &[u8],
    trust: &Trust,
    target: &BundleTarget,
    floor: &BundleFloor,
    inputs: &RecoveryInputs,
) -> Result<Verified<RecoveryManifest>, Error> {
    let (bundle, _) = check_bundle(raw_bundle, trust, target, floor, BundleUse::ArmedRecovery)?;
    let b = &bundle.payload;
    if b.version != floor.highest_seen
        || bundle.raw_envelope_digest != floor.digest
        || floor.min_domain != 2
    {
        return Err(Error::Rollback);
    }
    let manifest = verify_recovery_manifest(raw_manifest, trust, b, target.host)?;
    let m = &manifest.payload;
    if m.issued >= b.expires || m.expires <= b.issued {
        return Err(Error::Time);
    }
    if inputs.arm_nonce == &[0; 32]
        || m.arm_nonce != inputs.arm_nonce
        || !m
            .allowed_recovery_sids
            .iter()
            .any(|sid| inputs.caller_sids.contains(&sid.as_str()))
    {
        return Err(Error::Target);
    }
    check_audit_apps(&m.applocker_audit_xml)?;
    let mut images = std::collections::HashMap::new();
    for image in inputs.images {
        if images.insert(image.policy_guid, image).is_some() {
            return Err(Error::Format);
        }
    }
    let bindings: Vec<_> = m
        .cip_bindings
        .iter()
        .filter(|c| c.build_profile == inputs.build_profile)
        .collect();
    let bases: std::collections::HashSet<_> = bindings
        .iter()
        .filter(|c| c.policy_guid == c.base_guid)
        .map(|c| &c.policy_guid)
        .collect();
    if bases.is_empty() || bindings.len() != images.len() {
        return Err(Error::Target);
    }
    for c in bindings {
        if !bases.contains(&c.base_guid) {
            return Err(Error::Format);
        }
        check_recovery_image(c, images.get(c.policy_guid.as_str()).ok_or(Error::Target)?)?;
    }
    Ok(manifest)
}
