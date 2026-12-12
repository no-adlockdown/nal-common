//! Stage 1 audit compiler. Trusted paths are exact ACL-reviewed policy patterns for the target host group.
use common_policy::{matcher::Value as Match, rule::Action, scope::Value as Scope, *};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use uuid::Uuid;

pub const ELEVATED_SID: &str = "{{NAL_ELEVATED_SID}}";
const BLOCKED: &[&str] = &[
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "cscript.exe",
    "wscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "schtasks.exe",
    "sc.exe",
    "wmic.exe",
    "msbuild.exe",
    "installutil.exe",
];
type Result<T> = std::result::Result<T, String>;

#[derive(Default)]
struct Wdac {
    files: String,
    refs: String,
    signers: String,
    signer_refs: String,
    base_allowed_refs: String,
    ci: String,
}

fn guid(s: &str) -> Uuid {
    Uuid::new_v5(&Uuid::NAMESPACE_URL, s.as_bytes())
}
fn xml(s: &str) -> Result<String> {
    if s.chars()
        .any(|c| c < ' ' || matches!(c, '\u{fffe}' | '\u{ffff}'))
    {
        return Err("invalid XML attribute".into());
    }
    Ok(s.replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;"))
}

fn validate(m: &Match, trusted: &[String]) -> Result<()> {
    match m {
        Match::Hash(h) if h.authenticode_sha256.len() == 32 => (),
        Match::Publisher(p)
            if [20, 32, 48, 64].contains(&p.ca_tbs_hash.len())
                && [&p.leaf_cn, &p.publisher_dn]
                    .into_iter()
                    .all(|v| !v.is_empty() && !v.contains(['*', '?']))
                && [&p.original_filename, &p.product]
                    .into_iter()
                    .flatten()
                    .all(|v| !v.is_empty() && !v.contains(['*', '?'])) =>
        {
            let low = p.min_version.as_deref().unwrap_or("0.0.0.0");
            let high = p
                .max_version
                .as_deref()
                .unwrap_or("65535.65535.65535.65535");
            if version_parts(low)
                .zip(version_parts(high))
                .is_none_or(|(l, h)| l > h)
            {
                return Err("invalid publisher version range".into());
            }
        }
        Match::Path(s)
            if trusted.contains(s)
                && s.starts_with("%OSDRIVE%\\")
                && !s.contains("..")
                && !s[10..].contains(['%', ':', '/', '?', '*'])
                && !s.ends_with('\\') =>
        {
            ()
        }
        _ => return Err(
            "unsupported matcher, malformed identity, or path without exact trusted ACL evidence"
                .into(),
        ),
    }
    Ok(())
}

// Without inventory, distinct matcher classes may describe the same binary.
fn disjoint(a: &Match, b: &Match) -> bool {
    match (a, b) {
        (Match::Hash(x), Match::Hash(y)) => x.authenticode_sha256 != y.authenticode_sha256,

        _ => false,
    }
}

impl Wdac {
    fn add(&mut self, m: &Match, id: Uuid, deny: bool) -> Result<()> {
        let action = if deny { "Deny" } else { "Allow" };
        let suffix = format!("NAL_{}", id.simple().to_string().to_ascii_uppercase());
        let file_id = format!("ID_{}_{suffix}", action.to_ascii_uppercase());
        let attr = match m {
            Match::Hash(h) => format!("Hash=\"{}\"", hex::encode_upper(&h.authenticode_sha256)),
            Match::Path(path) => format!("FilePath=\"{}\"", xml(path)?),
            Match::Publisher(p) => {
                let signer = format!("ID_SIGNER_{suffix}");
                let attr_id = format!("ID_FILEATTRIB_{suffix}");
                let mut attrs = String::new();
                for (k, v) in [
                    ("ProductName", &p.product),
                    ("FileName", &p.original_filename),
                    ("MinimumFileVersion", &p.min_version),
                ] {
                    if let Some(v) = v {
                        write!(attrs, " {k}=\"{}\"", xml(v)?).unwrap();
                    }
                }
                let mut file_ref = String::new();
                if !attrs.is_empty() {
                    write!(
                        self.files,
                        "<FileAttrib ID=\"{attr_id}\" FriendlyName=\"{suffix}\"{attrs}/>"
                    )
                    .unwrap();
                    file_ref = format!("<FileAttribRef RuleID=\"{attr_id}\"/>");
                }
                write!(self.signers,"<Signer ID=\"{signer}\" Name=\"{suffix}\"><CertRoot Type=\"TBS\" Value=\"{}\"/><CertPublisher Value=\"{}\"/>{file_ref}</Signer>",hex::encode_upper(&p.ca_tbs_hash),xml(&p.leaf_cn)?).unwrap();
                let reference = if deny {
                    "DeniedSigner"
                } else {
                    "AllowedSigner"
                };
                write!(self.signer_refs, "<{reference} SignerId=\"{signer}\"/>").unwrap();
                if !deny {
                    write!(self.ci, "<CiSigner SignerId=\"{signer}\"/>").unwrap();
                }
                return Ok(());
            }
            Match::Package(_) => return Err("package matcher requires packaged app backend".into()),
        };
        write!(
            self.files,
            "<{action} ID=\"{file_id}\" FriendlyName=\"{suffix}\" {attr}/>"
        )
        .unwrap();
        write!(self.refs, "<FileRuleRef RuleID=\"{file_id}\"/>").unwrap();
        Ok(())
    }
    fn render(self, group: &str, version: u64, base: bool, audit: bool) -> Vec<u8> {
        let base_id = guid(&format!("NAL/Base/{group}")).braced().to_string();
        let id = if base {
            base_id.clone()
        } else {
            guid(&format!("NAL/Apps/{group}")).braced().to_string()
        };
        let kind = if base { "Base" } else { "Supplemental" };
        let options = if base {
            vec![
                "Enabled:UMCI",
                "Enabled:Audit Mode",
                "Enabled:Unsigned System Integrity Policy",
                "Enabled:Boot Audit On Failure",
                "Required:Enforce Store Applications",
                "Enabled:Update Policy No Reboot",
                "Enabled:Allow Supplemental Policies",
            ]
        } else {
            vec![
                "Enabled:Unsigned System Integrity Policy",
                "Enabled:Inherit Default Policy",
            ]
        };
        let rules = options
            .iter()
            .filter(|o| audit || **o != "Enabled:Audit Mode")
            .map(|o| format!("<Rule><Option>{o}</Option></Rule>"))
            .collect::<String>();
        let container = if base {
            "DeniedSigners"
        } else {
            "AllowedSigners"
        };
        let mut refs = String::new();
        if !self.signer_refs.is_empty() {
            write!(refs, "<{container}>{}</{container}>", self.signer_refs).unwrap();
        }
        if !self.refs.is_empty() {
            write!(refs, "<FileRulesRef>{}</FileRulesRef>", self.refs).unwrap();
        }
        let v = format!(
            "{}.{}.{}.{}",
            version >> 48,
            (version >> 32) & 65535,
            (version >> 16) & 65535,
            version & 65535
        );
        if base {
            return format!(
                include_str!("base.xml.in"),
                version = v,
                base_id = base_id,
                rules = rules,
                files = self.files,
                signers = self.signers,
                refs = refs,
                ci = self.ci,
                allowed = self.base_allowed_refs
            )
            .into_bytes();
        }
        format!("<SiPolicy xmlns=\"urn:schemas-microsoft-com:sipolicy\" PolicyType=\"{kind} Policy\"><VersionEx>{v}</VersionEx><PolicyID>{id}</PolicyID><BasePolicyID>{base_id}</BasePolicyID><PlatformID>{{2E07F7E4-194C-4D20-B7C9-6F44A6C5A234}}</PlatformID><Rules>{rules}</Rules><EKUs/><FileRules>{}</FileRules><Signers>{}</Signers><SigningScenarios><SigningScenario Value=\"12\" ID=\"ID_SIGNINGSCENARIO_WINDOWS\"><ProductSigners>{refs}</ProductSigners></SigningScenario></SigningScenarios><UpdatePolicySigners/><CiSigners>{}</CiSigners></SiPolicy>\n",self.files,self.signers,self.ci).into_bytes()
    }
}

fn app_condition(m: &Match) -> Result<(&'static str, String)> {
    let (tag,cond)=match m{
        Match::Hash(h)=>("FileHash",format!("<FileHashCondition><FileHash Type=\"SHA256\" Data=\"0x{}\"/></FileHashCondition>",hex::encode_upper(&h.authenticode_sha256))),
        Match::Path(path)=>("FilePath",format!("<FilePathCondition Path=\"{}\"/>",xml(path)?)),
        Match::Publisher(p)=>("FilePublisher",format!("<FilePublisherCondition PublisherName=\"{}\" ProductName=\"{}\" BinaryName=\"{}\"><BinaryVersionRange LowSection=\"{}\" HighSection=\"{}\"/></FilePublisherCondition>",xml(&p.publisher_dn)?,xml(p.product.as_deref().unwrap_or("*"))?,xml(p.original_filename.as_deref().unwrap_or("*"))?,p.min_version.as_deref().unwrap_or("*"),p.max_version.as_deref().unwrap_or("*"))),
        Match::Package(_)=>return Err("unsupported package matcher".into())
    };
    Ok((tag, cond))
}
fn app_rule(m: &Match, id: Uuid, name: &str, sid: &str, action: &str) -> Result<String> {
    let (tag, cond) = app_condition(m)?;
    Ok(format!("<{tag}Rule Id=\"{id}\" Name=\"{}\" Description=\"\" UserOrGroupSid=\"{sid}\" Action=\"{action}\"><Conditions>{cond}</Conditions></{tag}Rule>",xml(name)?))
}

/// Check coverage of AppLocker identities against the WDAC inputs before publishing.
pub fn validate_ceiling(
    user_allows: &[Match],
    device_allows: &[Match],
    device_denies: &[Match],
) -> Result<()> {
    for identity in user_allows {
        if !device_allows.contains(identity)
            || device_denies.iter().any(|deny| !disjoint(identity, deny))
        {
            return Err("shadowed allow: cannot prove effective WDAC coverage".into());
        }
    }
    Ok(())
}

pub struct Compiled {
    pub bundle: Bundle,
    pub warnings: Vec<String>,
}
pub fn compile_audit(
    mut policy: Policy,
    group: &str,
    version: u64,
    issued_at: i64,
    expires_at: i64,
    trusted_paths: &[String],
) -> Result<Compiled> {
    if group.is_empty() || version == 0 || issued_at > expires_at {
        return Err("invalid bundle metadata".into());
    }
    policy.rules.sort_by(|a, b| a.id.cmp(&b.id));
    let mut seen = BTreeSet::new();
    let mut allowed = Vec::new();
    let mut denied = Vec::new();
    let mut user_allows = Vec::new();
    let mut base = Wdac::default();
    let mut apps = Wdac::default();
    let mut collections = BTreeMap::<&str, String>::new();
    let mut warnings = Vec::new();
    for r in &mut policy.rules {
        let id = Uuid::parse_str(&r.id).map_err(|_| "invalid rule UUID")?;
        if !seen.insert(id) || id.to_string() != r.id {
            return Err("duplicate or noncanonical rule UUID".into());
        }
        let m = r
            .matcher
            .as_ref()
            .and_then(|m| m.value.as_ref())
            .ok_or("missing matcher")?;
        validate(m, trusted_paths)?;
        let action = r.action.as_ref().ok_or("missing action")?;
        let scope = r
            .scope
            .as_mut()
            .and_then(|s| s.value.as_mut())
            .ok_or("missing scope")?;
        let everyone = matches!(scope, Scope::Everyone(_));
        let mut sids = match scope {
            Scope::Everyone(_) => vec!["S-1-1-0".into()],
            Scope::Principals(p) => {
                if p.sids.is_empty()
                    || p.sids.len() > 4096
                    || !p.sids.iter().all(|s| valid_sid(s) && s != "S-1-1-0")
                {
                    return Err("invalid SID scope".into());
                }
                p.sids.sort();
                p.sids.dedup();
                p.sids.clone()
            }
        };
        let deny = matches!(action, Action::Deny(_));
        let broker = matches!(action, Action::Elevate(_) | Action::DropRightsTemplate(_));
        if !broker
            && (r
                .conditions
                .as_ref()
                .is_some_and(|c| c != &Conditions::default())
                || r.not_before.is_some()
                || r.not_after.is_some())
        {
            return Err("OS cannot enforce conditional rule".into());
        }
        if r.name.is_empty() || r.name.encode_utf16().count() > 1024 {
            return Err("invalid rule name".into());
        }
        if let (Some(start), Some(end)) = (r.not_before, r.not_after) {
            if start > end {
                return Err("invalid validity window".into());
            }
        }
        if let Action::DropRightsTemplate(id) = action {
            if id.is_empty() {
                return Err("missing restriction template".into());
            }
        }
        if let Action::Elevate(e) = action {
            if e.template_id.is_empty() || ElevationFlow::try_from(e.flow).is_err() {
                return Err("invalid elevation template or flow".into());
            }
            if let Match::Publisher(p) = m {
                if p.original_filename.is_none()
                    || BLOCKED.iter().any(|s| {
                        p.original_filename
                            .as_ref()
                            .unwrap()
                            .eq_ignore_ascii_case(s)
                    })
                {
                    return Err("unsafe elevation publisher".into());
                }
            }
            if let Match::Path(p) = m {
                if BLOCKED
                    .iter()
                    .any(|s| p.rsplit('\\').next().unwrap_or("").eq_ignore_ascii_case(s))
                {
                    return Err("unsafe elevation path".into());
                }
            }
            sids = vec![ELEVATED_SID.into()];
        }
        let kind = FileKind::try_from(r.file_kind).map_err(|_| "invalid file kind")?;
        if matches!(kind, FileKind::Packaged) || (kind == FileKind::Dll && !everyone) {
            return Err("unsupported collection/scope".into());
        }
        if let Match::Publisher(p) = m {
            if p.max_version.is_some() {
                if (everyone && deny) || kind == FileKind::Dll {
                    return Err("WDAC cannot enforce publisher upper bound".into());
                }
                warnings.push(format!(
                    "{}: upper version limit enforced by AppLocker and broker",
                    r.id
                ));
            }
        }
        if deny && everyone {
            base.add(m, id, true)?;
            denied.push(m.clone());
            continue;
        }
        if !deny {
            apps.add(m, id, false)?;
            allowed.push(m.clone());
        }
        let collection = match kind {
            FileKind::Exe => "Exe",
            FileKind::Msi => "Msi",
            FileKind::Script => "Script",
            FileKind::Dll => continue,
            FileKind::Packaged => unreachable!(),
        };
        if !deny {
            user_allows.push(m.clone());
        }
        for sid in sids {
            let rid = guid(&format!("NAL/App/{id}/{sid}"));
            collections
                .entry(collection)
                .or_default()
                .push_str(&app_rule(
                    m,
                    rid,
                    &r.name,
                    &sid,
                    if deny { "Deny" } else { "Allow" },
                )?);
        }
    }
    validate_ceiling(&user_allows, &allowed, &denied)?;
    for name in BLOCKED {
        let path = format!("*\\{name}");
        collections.entry("Exe").or_default().push_str(&app_rule(
            &Match::Path(path),
            guid(&format!("NAL/marker/{name}")),
            name,
            ELEVATED_SID,
            "Deny",
        )?);
    }
    let mut xml = String::from("<AppLockerPolicy Version=\"1\">");
    for (collection, rules) in collections {
        write!(xml,"<RuleCollection Type=\"{collection}\" EnforcementMode=\"AuditOnly\">{rules}</RuleCollection>").unwrap();
    }
    xml.push_str("</AppLockerPolicy>\n");
    Ok(Compiled {
        bundle: Bundle {
            host_group_id: group.into(),
            version,
            issued_at,
            expires_at,
            wdac_base_xml: base.render(group, version, true, true),
            wdac_supplemental_xml: vec![apps.render(group, version, false, true)],
            applocker_xml: xml.into_bytes(),
            broker_rules: Some(policy),
        },
        warnings,
    })
}

mod v2;
pub use v2::*;
