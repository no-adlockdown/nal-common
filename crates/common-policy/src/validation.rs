use super::*;
use m2::{
    rule_v2::{Execution, Selector},
    *,
};
use std::collections::HashSet;

pub fn valid_id(s: &str) -> bool {
    uuid::Uuid::parse_str(s).is_ok_and(|id| id.to_string() == s)
}
fn component(s: &str) -> bool {
    let stem = s.split('.').next().unwrap_or_default().to_ascii_uppercase();
    !s.is_empty()
        && !s.ends_with(['.', ' '])
        && !s.contains(['\\', '/', '*', '?', ':', '"', '<', '>', '|', '~', '%'])
        && !s.chars().any(char::is_control)
        && !matches!(
            stem.as_str(),
            "CON" | "NUL" | "AUX" | "PRN" | "CONIN$" | "CONOUT$"
        )
        && !["COM", "LPT"].iter().any(|p| {
            stem.strip_prefix(p).is_some_and(|n| {
                n.len() == 1 && n.as_bytes()[0].is_ascii_digit() || matches!(n, "¹" | "²" | "³")
            })
        })
}
pub fn valid_local_path(p: &str) -> bool {
    let b = p.as_bytes();
    b.len() > 3
        && b[0].is_ascii_alphabetic()
        && &b[1..3] == b":\\"
        && p[3..].split('\\').all(component)
}
pub fn paths_overlap(a: &str, b: &str) -> bool {
    fn under(a: &str, b: &str) -> bool {
        a.strip_prefix(b)
            .is_some_and(|s| s.is_empty() || s.starts_with('\\'))
    }
    let (a, b) = (a.to_uppercase(), b.to_uppercase());
    under(&a, &b) || under(&b, &a)
}
pub fn valid_elevation_template(t: &str) -> bool {
    matches!(t, "elev.app" | "elev.installer" | "elev.app.nochild")
}
pub fn valid_drop_template(t: &str) -> bool {
    matches!(t, "drop.standard" | "drop.low")
}

pub fn validate_attributes(a: &Attributes, required: bool) -> Result<(), &'static str> {
    let strings = [
        &a.product,
        &a.original_filename,
        &a.internal_name,
        &a.description,
    ];
    let n = strings.iter().filter(|v| v.is_some()).count();
    if n > 1 {
        return Err("L-LOSS-MULTI-ATTRIB");
    }
    if a.company.is_some()
        || (n == 0 && (required || a.min_version.is_some() || a.max_version.is_some()))
        || strings.into_iter().flatten().any(|s| {
            s.trim().is_empty() || s.contains(['*', '?']) || s.chars().any(char::is_control)
        })
    {
        return Err("unsupported FileAttrib");
    }
    let lo = version_parts(a.min_version.as_deref().unwrap_or("0.0.0.0"));
    let hi = version_parts(
        a.max_version
            .as_deref()
            .unwrap_or("65535.65535.65535.65535"),
    );
    if lo.zip(hi).is_none_or(|(l, h)| l > h) {
        return Err("invalid version range");
    }
    Ok(())
}

pub fn validate_rule_v2(r: &RuleV2) -> Result<(), &'static str> {
    if !valid_id(&r.id)
        || FileKind::try_from(r.kind).is_err()
        || r.start.zip(r.end).is_some_and(|(a, b)| a >= b)
    {
        return Err("invalid rule metadata");
    }
    if r.conditions
        .as_ref()
        .is_some_and(|c| c.max_uses == Some(0) || c.motw_max_zone.is_some_and(|z| z > 4))
    {
        return Err("invalid broker condition");
    }
    let everyone = match r.scope.as_ref().and_then(|s| s.value.as_ref()) {
        Some(scope::Value::Everyone(_)) => true,
        Some(scope::Value::Principals(s))
            if !s.sids.is_empty() && s.sids.iter().all(|s| valid_sid(s) && s != "S-1-1-0") =>
        {
            false
        }
        _ => return Err("invalid scope"),
    };
    match (r.action, &r.execution) {
        (1 | 2 | 5, None)
            if r.conditions
                .as_ref()
                .is_none_or(|c| c == &Conditions::default())
                && r.start.is_none()
                && r.end.is_none() =>
        {
            ()
        }
        (3, Some(Execution::Elevation(e)))
            if valid_elevation_template(&e.template_id)
                && (1..=4).contains(&e.flow)
                && e.max_duration_seconds != Some(0)
                && e.require_staging
                && !(e.flow == 1 && r.conditions.as_ref().is_some_and(|c| c.require_online)) =>
        {
            ()
        }
        (4, Some(Execution::DropTemplateId(t))) if valid_drop_template(t) => (),
        _ => return Err("invalid action, execution or conditions"),
    }
    if matches!(r.action, 3 | 4)
        && !matches!(
            FileKind::try_from(r.kind),
            Ok(FileKind::Exe | FileKind::Msi)
        )
    {
        return Err("unsupported broker file kind");
    }
    match r.selector.as_ref().ok_or("missing selector")? {
        Selector::DeviceDenyAttrs(a)
            if everyone
                && r.action == 2
                && matches!(
                    FileKind::try_from(r.kind),
                    Ok(FileKind::Exe | FileKind::Dll)
                ) =>
        {
            validate_attributes(a, true)?
        }
        Selector::DeviceDenyAttrs(_) => return Err("V-1"),
        Selector::ManagedPath(p) if valid_local_path(p) && !matches!(r.action, 3 | 4) => (),
        Selector::SignerAndAttrs(s) => {
            let p = s.publisher.as_ref().ok_or("missing publisher")?;
            if ![20, 32, 48, 64].contains(&p.ca_tbs_hash.len())
                || [&p.leaf_cn, &p.publisher_dn]
                    .iter()
                    .any(|s| s.trim().is_empty() || s.contains(['*', '?']))
                || s.leaf_pin.is_some()
                || s.root_pin.is_some()
            {
                return Err("invalid publisher identity");
            }
            signer_attributes(s)?;
        }
        Selector::Hash(h)
            if h.file_sha256.as_ref().is_some_and(|h| h.len() == 32)
                && h.authenticode_sha256.len() == 32
                && h.applocker_hash.as_ref().is_none_or(|h| h.len() == 32)
                && h.page_hashes.iter().all(|h| h.len() == 32)
                && h.authenticode_sha1.as_ref().is_none_or(|h| h.len() == 20) =>
        {
            ()
        }
        _ => return Err("unsupported selector"),
    }
    Ok(())
}

pub fn signer_attributes(s: &Signer) -> Result<Attributes, &'static str> {
    let p = s.publisher.as_ref().ok_or("missing publisher")?;
    let mut a = s.attrs.clone().unwrap_or_default();
    for (dest, source) in [
        (&mut a.product, &p.product),
        (&mut a.original_filename, &p.original_filename),
        (&mut a.min_version, &p.min_version),
        (&mut a.max_version, &p.max_version),
    ] {
        if let Some(value) = source {
            if dest.as_ref().is_some_and(|v| v != value) {
                return Err("conflicting publisher attributes");
            }
            *dest = Some(value.clone());
        }
    }
    validate_attributes(&a, false)?;
    Ok(a)
}

pub fn validate_acl_rule(a: &AclRule) -> Result<(), &'static str> {
    if !valid_id(&a.rule_id)
        || !valid_id(&a.root_id)
        || a.host.is_empty()
        || a.revision == 0
        || !valid_sid(&a.trustee_sid)
        || a.nbf >= a.exp
        || !matches!(a.scope.as_str(), "self" | "tree")
        || !matches!(a.coverage.as_str(), "strict" | "managed_only")
        || !matches!(a.kind.as_str(), "file" | "directory")
        || (a.kind == "file" && (a.scope == "tree" || a.mask == 0x00100006))
        || a.mask == 0
        || a.mask & !0x001301bf != 0
        || !a.relative_components.iter().all(|s| component(s))
        || a.target_volume_file_id
            .as_ref()
            .is_none_or(|id| id.file_id.len() != 16)
    {
        return Err("invalid ACL rule");
    }
    Ok(())
}

pub fn validate_policy_v2(b: &BundleV2) -> Result<(), &'static str> {
    let mut modes = HashSet::new();
    for m in &b.collection_modes {
        if !matches!(
            m.collection.as_str(),
            "WDAC" | "Exe" | "Dll" | "Msi" | "Script" | "Appx"
        ) || !matches!(m.mode.as_str(), "Audit" | "Enforce")
            || !modes.insert(&m.collection)
        {
            return Err("unknown or duplicate collection mode");
        }
    }
    if !b.retained_admin_sids.iter().all(|s| valid_sid(s))
        || (b.enforce_local_admins && b.retained_admin_sids.is_empty())
    {
        return Err("invalid retained administrators");
    }
    let mut ids = HashSet::new();
    for r in &b.rules {
        validate_rule_v2(r)?;
        if !ids.insert(&r.id) {
            return Err("duplicate rule ID");
        }
    }
    let mut roots = std::collections::HashMap::new();
    for root in &b.roots {
        if !valid_id(&root.root_id)
            || !b.host_ids.contains(&root.host)
            || root.file_id.len() != 16
            || !valid_local_path(&root.path)
            || [
                "Windows",
                "Program Files",
                "Program Files (x86)",
                r"ProgramData\NAL",
                "Boot",
                "Recovery",
                "EFI",
            ]
            .iter()
            .any(|d| paths_overlap(&root.path[3..], d))
            || roots.insert((&root.host, &root.root_id), root).is_some()
        {
            return Err("ACL-EXEC-1: invalid or protected root");
        }
    }
    for a in &b.acl {
        let root = roots
            .get(&(&a.host, &a.root_id))
            .ok_or("unknown ACL root")?;
        validate_acl_rule(a)?;
        if !ids.insert(&a.rule_id)
            || !a.target_volume_file_id.as_ref().is_some_and(|id| {
                id.volume == root.volume
                    && id.file_id.len() == 16
                    && (!a.relative_components.is_empty() || id.file_id == root.file_id)
            })
        {
            return Err("invalid ACL");
        }
        let mut path = root.path.clone();
        for c in &a.relative_components {
            path.push('\\');
            path.push_str(c);
        }
        if a.mask & 0x10116 != 0 && b.rules.iter().any(|r| {
            r.action == 1
                && matches!(&r.selector,Some(Selector::ManagedPath(p)) if paths_overlap(&path,p))
        }) {
            return Err("ACL-EXEC-1");
        }
    }
    Ok(())
}

/// Match only service-collected WinVerifyTrust evidence. The caller performs chain,
/// timestamp and revocation verification on the open file before constructing it.
pub fn matches_verified_publisher(s: &Signer, e: &Evidence) -> bool {
    let Some(p) = &s.publisher else { return false };
    let Ok(a) = signer_attributes(s) else {
        return false;
    };
    if e.trust_status != 0
        || e.collection_error.is_some()
        || e.chain_der_hashes.is_empty()
        || !e.chain_der_hashes.iter().all(|d| d.len() == 32)
        || p.ca_tbs_hash.is_empty()
        || p.ca_tbs_hash != e.ca_tbs
        || p.leaf_cn.is_empty()
        || p.leaf_cn != e.leaf_cn
        || p.publisher_dn.is_empty()
        || p.publisher_dn != e.publisher_dn
        || s.root_pin.is_some()
        || s.leaf_pin.is_some()
    {
        return false;
    }
    let observed = e.attribs.clone().unwrap_or_default();
    for (required, actual) in [
        (&a.product, &observed.product),
        (&a.original_filename, &observed.original_filename),
        (&a.internal_name, &observed.internal_name),
        (&a.description, &observed.description),
    ] {
        if required.is_some() && required != actual {
            return false;
        }
    }
    if a.min_version.is_some() || a.max_version.is_some() {
        let Some(v) = version_parts(&e.file_version) else {
            return false;
        };
        if a.min_version
            .as_deref()
            .and_then(version_parts)
            .is_some_and(|l| v < l)
            || a.max_version
                .as_deref()
                .and_then(version_parts)
                .is_some_and(|h| v > h)
        {
            return false;
        }
    }
    true
}

#[derive(Debug, PartialEq, Eq)]
pub struct AclContribution {
    pub flags: u8,
    pub mask: u32,
}
/// ACE contributions for one already verified object. The ACL writer skips
/// reparse points and protected children before calling this projection.
pub fn acl_contributions(
    rule: &AclRule,
    is_target: bool,
    is_directory: bool,
) -> Result<Vec<AclContribution>, &'static str> {
    let mask = rule.mask;
    if mask == 0
        || mask & !0x001301bf != 0
        || !matches!(rule.scope.as_str(), "self" | "tree")
        || (is_target && is_directory != (rule.kind == "directory"))
    {
        return Err("invalid ACL projection");
    }
    if !is_target && rule.scope == "self" {
        return Ok(vec![]);
    }
    if is_directory && is_target {
        let own = mask & !0x10000;
        if rule.scope == "tree" && own != mask {
            return Ok(vec![
                AclContribution {
                    flags: 0,
                    mask: own,
                },
                AclContribution { flags: 0x0b, mask },
            ]);
        }
        return Ok(vec![AclContribution {
            flags: if rule.scope == "tree" { 3 } else { 0 },
            mask: own,
        }]);
    }
    Ok(vec![AclContribution {
        flags: if is_directory { 3 } else { 0 },
        mask,
    }])
}
