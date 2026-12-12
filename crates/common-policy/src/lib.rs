pub use common_proto::*;

/// Windows SID string in decimal, canonical form. Reject aliases and wildcards.
pub fn valid_sid(s: &str) -> bool {
    fn decimal<T: std::str::FromStr + ToString>(s: &str) -> Option<T> {
        s.parse::<T>().ok().filter(|v| v.to_string() == s)
    }
    let Some(tail) = s.strip_prefix("S-1-") else {
        return false;
    };
    let mut fields = tail.split('-');
    let authority = fields.next().and_then(decimal::<u64>);
    let subs = fields.collect::<Vec<_>>();
    authority.is_some_and(|a| a < 1 << 48)
        && (1..=15).contains(&subs.len())
        && subs.iter().all(|s| decimal::<u32>(s).is_some())
}

pub fn version_parts(s: &str) -> Option<[u16; 4]> {
    s.split('.')
        .map(|part| part.parse::<u16>().ok().filter(|n| n.to_string() == part))
        .collect::<Option<Vec<_>>>()?
        .try_into()
        .ok()
}

mod arguments;
pub use arguments::*;
mod validation;
pub use validation::*;

pub const GRANT_INSTALLED: &str = "GrantInstalled";
pub const GRANT_CONSUMED: &str = "GrantConsumed";
pub const GRANT_FAILED: &str = "GrantFailed";

pub fn validate_receipt_phase(phase: &str) -> bool {
    matches!(
        phase,
        "Prepared"
            | "Applying"
            | "Applied"
            | "Partial"
            | "Failed"
            | "recovery"
            | "acl-status"
            | GRANT_INSTALLED
            | GRANT_CONSUMED
            | GRANT_FAILED
    )
}

pub fn validate_grant_receipt(event: &m2::GrantReceiptEvent) -> bool {
    event.seq > 0
        && valid_id(&event.grant_id)
        && valid_id(&event.request_id)
        && event.grant_envelope_sha256.len() == 32
        && event.occurred_at_unix > 0
        && event.error.len() <= 1024
        && match event.phase.as_str() {
            GRANT_INSTALLED | GRANT_CONSUMED => event.error.is_empty(),
            GRANT_FAILED => !event.error.trim().is_empty(),
            _ => false,
        }
}
