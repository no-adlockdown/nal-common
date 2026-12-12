use super::*;
use common_policy::m2::{self, rule_v2::Selector, *};
use sha2::{Digest, Sha256};

/// Inputs established by host inventory, outside the submitted policy.
pub struct CompileProfile<'a> {
    pub build_profile: &'a str,
    pub elevated_sid: &'a str,
    /// IDs of exact inventory Allow rules that must survive supplemental removal.
    pub base_inventory_ids: &'a [String],
    /// Host inventory proves the WDAC/AppLocker intersection retains these SID rules' CA pins.
    pub verified_sid_publishers: &'a [RuleV2],
    /// Service, recovery, staging and executable-load directories identified on this host.
    pub protected_dirs: &'a [String],
    pub trusted_paths: &'a [String],
    /// Absolute, inspected directories excluded from protected path defaults.
    pub writable_or_staging_dirs: &'a [String],
}

fn attrs_xml(a: &Attributes) -> Result<String> {
    let mut out = String::new();
    for (name, value) in [
        ("ProductName", &a.product),
        ("FileName", &a.original_filename),
        ("InternalName", &a.internal_name),
        ("FileDescription", &a.description),
        ("MinimumFileVersion", &a.min_version),
        ("MaximumFileVersion", &a.max_version),
    ] {
        if let Some(v) = value {
            write!(out, " {name}=\"{}\"", xml(v)?).unwrap();
        }
    }
    Ok(out)
}
fn append_wdac(w: &mut Wdac, r: &RuleV2, id: Uuid, deny: bool) -> Result<()> {
    let selector = r.selector.as_ref().unwrap();
    let suffix = id.simple().to_string().to_ascii_uppercase();
    match selector {
        Selector::DeviceDenyAttrs(a) => {
            let fid = format!("ID_DENY_NAL_{suffix}");
            write!(
                w.files,
                "<Deny ID=\"{fid}\" FriendlyName=\"{suffix}\"{}/>",
                attrs_xml(a)?
            )
            .unwrap();
            write!(w.refs, "<FileRuleRef RuleID=\"{fid}\"/>").unwrap();
        }
        Selector::SignerAndAttrs(s) => {
            let attrs = attrs_xml(&signer_attributes(s)?)?;
            let signer = format!("ID_SIGNER_NAL_{suffix}");
            let p = s.publisher.as_ref().unwrap();
            let mut attr_ref = String::new();
            if !attrs.is_empty() {
                write!(
                    w.files,
                    "<FileAttrib ID=\"ID_FILEATTRIB_NAL_{suffix}\" FriendlyName=\"{suffix}\"{attrs}/>"
                )
                .unwrap();
                attr_ref = format!("<FileAttribRef RuleID=\"ID_FILEATTRIB_NAL_{suffix}\"/>");
            }
            write!(w.signers,"<Signer ID=\"{signer}\" Name=\"{suffix}\"><CertRoot Type=\"TBS\" Value=\"{}\"/><CertPublisher Value=\"{}\"/>{attr_ref}</Signer>",hex::encode_upper(&p.ca_tbs_hash),xml(&p.leaf_cn)?).unwrap();
            let reference = if deny {
                "DeniedSigner"
            } else {
                "AllowedSigner"
            };
            write!(w.signer_refs, "<{reference} SignerId=\"{signer}\"/>").unwrap();
            write!(w.ci, "<CiSigner SignerId=\"{signer}\"/>").unwrap();
        }
        Selector::Hash(h) => w.add(&Match::Hash(h.clone()), id, deny)?,
        Selector::ManagedPath(p) => w.add(&Match::Path(p.clone()), id, deny)?,
    }
    Ok(())
}
fn app_identity(sel: &Selector) -> Result<Match> {
    match sel {
        Selector::Hash(h) => {
            let mut h = h.clone();
            h.authenticode_sha256 = h
                .applocker_hash
                .clone()
                .ok_or("missing measured AppLocker hash")?;
            Ok(Match::Hash(h))
        }
        Selector::SignerAndAttrs(s) => {
            let a = signer_attributes(s)?;
            if a.description.is_some() || a.internal_name.is_some() {
                return Err("unsupported AppLocker publisher attribute".into());
            }
            let mut p = s.publisher.clone().unwrap();
            p.product = a.product;
            p.original_filename = a.original_filename;
            p.min_version = a.min_version;
            p.max_version = a.max_version;
            Ok(Match::Publisher(p))
        }
        Selector::ManagedPath(p) => Ok(Match::Path(p.clone())),
        _ => Err("V-1".into()),
    }
}
fn mode(b: &BundleV2, collection: &str) -> Result<bool> {
    let mut m = b
        .collection_modes
        .iter()
        .filter(|m| m.collection == collection);
    let audit = match m.next().map(|m| m.mode.as_str()) {
        Some("Audit") => true,
        Some("Enforce") => false,
        _ => return Err(format!("missing or unknown mode for {collection}")),
    };
    if m.next().is_some() {
        return Err(format!("duplicate mode for {collection}"));
    }
    Ok(audit)
}

fn protected_defaults(collection: &str, exceptions: &str) -> String {
    let mut out = String::new();
    for path in [r"%WINDIR%\*", r"%PROGRAMFILES%\*"] {
        let id = guid(&format!("NAL/default/{collection}/{path}"));
        write!(out,"<FilePathRule Id=\"{id}\" Name=\"Protected {path}\" Description=\"\" UserOrGroupSid=\"S-1-1-0\" Action=\"Allow\"><Conditions><FilePathCondition Path=\"{path}\"/></Conditions><Exceptions>{exceptions}</Exceptions></FilePathRule>").unwrap();
    }
    out
}

/// Compile canonical XML for a single inventoried build. Both normal and recovery
/// builds use this entry point with separately reserved versions and signed modes.
pub fn compile_v2(b: &BundleV2, profile: &CompileProfile) -> Result<Vec<Artifact>> {
    validate_policy_v2(b)?;
    if b.version == 0
        || b.group_id.is_empty()
        || profile.build_profile.is_empty()
        || !valid_sid(profile.elevated_sid)
        || !profile.elevated_sid.starts_with("S-1-5-21-")
    {
        return Err("invalid compile profile".into());
    }
    if profile.elevated_sid.split('-').count() != 8
        || profile
            .elevated_sid
            .rsplit('-')
            .next()
            .and_then(|s| s.parse::<u32>().ok())
            .is_none_or(|n| n < 1000)
    {
        return Err("invalid dedicated elevated group".into());
    }
    for path in profile.protected_dirs {
        if !valid_local_path(path) || b.roots.iter().any(|root| paths_overlap(path, &root.path)) {
            return Err("ACL-EXEC-1: protected inventory path".into());
        }
    }
    let audit = mode(b, "WDAC")?;
    if b.collection_modes.iter().any(|m| {
        !matches!(
            m.collection.as_str(),
            "WDAC" | "Exe" | "Dll" | "Msi" | "Script" | "Appx"
        )
    }) {
        return Err("unsupported collection mode".into());
    }
    let mut base = Wdac::default();
    let mut apps = Wdac::default();
    let mut rules: Vec<_> = b.rules.iter().collect();
    rules.sort_by_key(|r| &r.id);
    for id in profile.base_inventory_ids {
        let r = b
            .rules
            .iter()
            .find(|r| &r.id == id)
            .ok_or("unknown inventory rule")?;
        if r.action != 1
            || !matches!(
                r.scope.as_ref().and_then(|s| s.value.as_ref()),
                Some(Scope::Everyone(_))
            )
            || !match &r.selector {
                Some(Selector::Hash(_)) => true,
                Some(Selector::SignerAndAttrs(s)) => {
                    let a = signer_attributes(s)?;
                    a.original_filename.is_some() && a.min_version.is_some()
                }
                _ => false,
            }
        {
            return Err("unsafe base inventory rule".into());
        }
    }
    let mut exceptions = String::new();
    for d in [
        r"%WINDIR%\Temp",
        r"%WINDIR%\Tasks",
        r"%WINDIR%\Tracing",
        r"%WINDIR%\System32\spool\drivers\color",
        r"%WINDIR%\System32\Tasks",
    ]
    .into_iter()
    .chain(profile.writable_or_staging_dirs.iter().map(String::as_str))
    {
        write!(exceptions, "<FilePathCondition Path=\"{}\\*\"/>", xml(d)?).unwrap();
    }
    for d in profile.writable_or_staging_dirs {
        if !valid_local_path(d) {
            return Err("invalid inventoried path".into());
        }
    }
    let mut collections = BTreeMap::new();
    for col in ["Exe", "Dll", "Msi", "Script"] {
        collections.insert(col, String::new());
    }
    if b.collection_modes.iter().any(|m| m.collection == "Appx") {
        collections.insert("Appx", String::new());
    }
    let mut scoped_exceptions = BTreeMap::<&str, String>::new();
    let mut direct = Vec::new();
    let mut elevated = Vec::new();
    for r in rules {
        let sel = r.selector.as_ref().unwrap();
        let id = Uuid::parse_str(&r.id).unwrap();
        let everyone = matches!(r.scope.as_ref().unwrap().value, Some(Scope::Everyone(_)));
        if !everyone
            && matches!(sel, Selector::SignerAndAttrs(_))
            && !profile.verified_sid_publishers.contains(r)
        {
            return Err("unproven scoped publisher CA pin".into());
        }
        let col = match FileKind::try_from(r.kind).unwrap() {
            FileKind::Exe => "Exe",
            FileKind::Dll => "Dll",
            FileKind::Msi => "Msi",
            FileKind::Script => "Script",
            FileKind::Packaged
                if collections.contains_key("Appx")
                    && matches!(sel, Selector::SignerAndAttrs(_)) =>
            {
                "Appx"
            }
            _ => {
                return Err("packaged applications require Appx mode and verified publisher".into())
            }
        };
        if let Selector::ManagedPath(p) = sel {
            if !profile.trusted_paths.contains(p) {
                return Err("path lacks trusted ACL evidence".into());
            }
        }
        if r.action == 5 {
            continue;
        }
        if everyone && r.action == 2 {
            append_wdac(&mut base, r, id, true)?;
            continue;
        }
        let identity = app_identity(sel)?;
        if r.action != 2 {
            if profile.base_inventory_ids.contains(&r.id) {
                let mut inventory = Wdac::default();
                append_wdac(&mut inventory, r, id, false)?;
                base.files.push_str(&inventory.files);
                base.refs.push_str(&inventory.refs);
                base.signers.push_str(&inventory.signers);
                base.ci.push_str(&inventory.ci);
                base.base_allowed_refs.push_str(&inventory.signer_refs);
            } else {
                append_wdac(&mut apps, r, id, false)?;
            }
        }
        let sids = if r.action == 3 {
            elevated.push(identity.clone());
            vec![profile.elevated_sid]
        } else {
            if r.action != 2 {
                direct.push(identity.clone());
            }
            match r.scope.as_ref().unwrap().value.as_ref().unwrap() {
                Scope::Everyone(_) => vec!["S-1-1-0"],
                Scope::Principals(p) => p
                    .sids
                    .iter()
                    .map(String::as_str)
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect(),
            }
        };
        if r.action == 3 || (!everyone && r.action == 1) {
            let (_, condition) = app_condition(&identity)?;
            scoped_exceptions
                .entry(col)
                .or_default()
                .push_str(&condition);
        }
        for sid in sids {
            collections.get_mut(col).unwrap().push_str(&app_rule(
                &identity,
                guid(&format!("NAL/App/{id}/{sid}")),
                &r.id,
                sid,
                if r.action == 2 { "Deny" } else { "Allow" },
            )?);
        }
    }
    if elevated
        .iter()
        .any(|e| direct.iter().any(|d| !disjoint(e, d)))
    {
        return Err("overlapping direct and elevated identity".into());
    }
    for name in BLOCKED {
        collections.get_mut("Exe").unwrap().push_str(&app_rule(
            &Match::Path(format!("*\\{name}")),
            guid(&format!("NAL/marker/{name}")),
            name,
            profile.elevated_sid,
            "Deny",
        )?);
    }
    let base_id = guid(&format!("NAL/Base/{}", b.group_id)).to_string();
    let supp_id = guid(&format!("NAL/Apps/{}", b.group_id)).to_string();
    let artifact = |kind: String, id: String, base: String, bytes: Vec<u8>| Artifact {
        kind,
        policy_guid: id,
        base_guid: base,
        version_ex: b.version,
        sha256: Sha256::digest(&bytes).to_vec(),
        source: Some(m2::artifact::Source::InlineXml(bytes)),
        build_profile: profile.build_profile.into(),
    };
    let mut out = vec![
        artifact(
            "wdac-base".into(),
            base_id.clone(),
            base_id.clone(),
            base.render(&b.group_id, b.version, true, audit),
        ),
        artifact(
            "wdac-supplemental".into(),
            supp_id,
            base_id,
            apps.render(&b.group_id, b.version, false, audit),
        ),
    ];
    for (col, rules) in collections {
        let enforcement = if mode(b, col)? {
            "AuditOnly"
        } else {
            "Enabled"
        };
        let defaults = if col == "Appx" {
            String::new()
        } else {
            protected_defaults(
                col,
                &format!(
                    "{}{}",
                    exceptions,
                    scoped_exceptions.remove(col).unwrap_or_default()
                ),
            )
        };
        let data=format!("<AppLockerPolicy Version=\"1\"><RuleCollection Type=\"{col}\" EnforcementMode=\"{enforcement}\">{defaults}{rules}</RuleCollection></AppLockerPolicy>\n");
        out.push(artifact(
            format!("applocker-{col}"),
            String::new(),
            String::new(),
            data.into_bytes(),
        ));
    }
    Ok(out)
}

/// Compare the received build-profile artifacts with a fresh projection of signed
/// modes and rules. Blob content is verified by the downloader before preparation.
pub fn verify_compiled_artifacts(b: &BundleV2, p: &CompileProfile) -> Result<()> {
    let expected = compile_v2(b, p)?;
    let received: Vec<_> = b
        .artifacts
        .iter()
        .filter(|a| a.build_profile == p.build_profile)
        .collect();
    if received.len() != expected.len() {
        return Err("unexpected artifact set".into());
    }
    for mut canonical in expected {
        let a = received
            .iter()
            .find(|a| a.kind == canonical.kind)
            .ok_or("missing artifact")?;
        if let Some(artifact::Source::BlobRef(d)) = &a.source {
            if d != &canonical.sha256 {
                return Err("incorrect content address".into());
            }
            canonical.source = a.source.clone();
        }
        if &canonical != *a {
            return Err("artifact disagrees with signed policy or modes".into());
        }
    }
    Ok(())
}

#[derive(Debug)]
pub struct RuleProjection<'a> {
    pub rule: &'a RuleV2,
    pub wdac: Option<&'static str>,
    pub applocker_action: Option<&'static str>,
    pub applocker_sids: Vec<String>,
    pub broker_execution: Option<&'a rule_v2::Execution>,
}
pub struct Preview<'a> {
    pub artifacts: Vec<Artifact>,
    pub projections: Vec<RuleProjection<'a>>,
}

/// Report per-layer rule effects alongside the exact artifacts used for publication.
pub fn preview_v2<'a>(b: &'a BundleV2, p: &CompileProfile) -> Result<Preview<'a>> {
    let artifacts = compile_v2(b, p)?;
    let mut projections = Vec::new();
    for rule in &b.rules {
        let mut sids = match rule
            .scope
            .as_ref()
            .and_then(|s| s.value.as_ref())
            .ok_or("missing scope")?
        {
            Scope::Everyone(_) => vec!["S-1-1-0".into()],
            Scope::Principals(p) => p.sids.clone(),
        };
        let global_deny = rule.action == 2 && sids == ["S-1-1-0"];
        if rule.action == 3 {
            sids = vec![p.elevated_sid.into()];
        }
        let wdac = match rule.action {
            2 if global_deny => Some("Deny"),
            1 | 3 | 4 => Some("Allow"),
            _ => None,
        };
        let applocker_action = match rule.action {
            2 if !global_deny => Some("Deny"),
            1 | 3 | 4 => Some("Allow"),
            _ => None,
        };
        if applocker_action.is_none() {
            sids.clear();
        }
        projections.push(RuleProjection {
            rule,
            wdac,
            applocker_action,
            applocker_sids: sids,
            broker_execution: rule.execution.as_ref(),
        });
    }
    Ok(Preview {
        artifacts,
        projections,
    })
}
