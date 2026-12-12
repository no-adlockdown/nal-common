use super::*;
use common_proto::m2::{RevocationSet, SignedRevocationSet};
use std::collections::BTreeSet;

// IDs are opaque and case-sensitive. Reject aliases instead of trimming or folding them.
fn validate(set: &RevocationSet) -> Result<(), Error> {
    let mut ids = BTreeSet::new();
    if set.epoch == 0
        || set.issued_at_unix >= set.expires_at_unix
        || set.revoked_key_ids.iter().any(|id| {
            id.is_empty()
                || id.len() > 128
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                || !ids.insert(id)
        })
    {
        return Err(Error::Format);
    }
    Ok(())
}

pub fn sign_revocation_set(
    root: &SigningKey,
    set: &RevocationSet,
) -> Result<SignedRevocationSet, Error> {
    if set.encoded_len() > common_proto::MAX_ENVELOPE_BYTES {
        return Err(Error::Format);
    }
    validate(set)?;
    let raw_payload = set.encode_to_vec();
    let signature = root
        .sign(&signed_message(PayloadType::RevocationSet, &raw_payload))
        .to_bytes()
        .to_vec();
    Ok(SignedRevocationSet {
        raw_payload,
        signature,
    })
}

#[derive(Debug)]
pub struct VerifiedRevocationSet {
    set: RevocationSet,
    digest: [u8; 32],
}
impl VerifiedRevocationSet {
    pub fn epoch(&self) -> u64 {
        self.set.epoch
    }
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
    /// Use the returned union as Trust.revoked_key_ids; preserve local revocations.
    pub fn merged_key_ids(&self, trust: &Trust<'_>) -> Vec<String> {
        trust
            .revoked_key_ids
            .iter()
            .chain(&self.set.revoked_key_ids)
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }
}

/// Persist epoch and raw payload digest together after success. Only bootstrap uses floor zero.
pub fn verify_revocation_set(
    root_pub: &VerifyingKey,
    raw_bytes: &[u8],
    sig: &[u8],
    now: u64,
    min_epoch_floor: u64,
    prev_epoch_digest: Option<&[u8; 32]>,
) -> Result<VerifiedRevocationSet, Error> {
    if raw_bytes.len() > common_proto::MAX_ENVELOPE_BYTES {
        return Err(Error::Format);
    }
    let signature = Signature::from_slice(sig).map_err(|_| Error::Signature)?;
    root_pub
        .verify_strict(
            &signed_message(PayloadType::RevocationSet, raw_bytes),
            &signature,
        )
        .map_err(|_| Error::Signature)?;
    let set = RevocationSet::decode(raw_bytes).map_err(|_| Error::Format)?;
    validate(&set)?;
    if !(set.issued_at_unix..set.expires_at_unix).contains(&now) {
        return Err(Error::Time);
    }
    let digest = Sha256::digest(raw_bytes).into();
    if set.epoch < min_epoch_floor
        || (set.epoch == min_epoch_floor && prev_epoch_digest != Some(&digest))
    {
        return Err(Error::Rollback);
    }
    Ok(VerifiedRevocationSet { set, digest })
}
