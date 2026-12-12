use common_proto::{
    Bundle, EventBatch, KeyCert, PayloadType, SignedEnvelope, SignedKeyCert, TimeToken,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use prost::Message;
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error, PartialEq)]
pub enum Error {
    #[error("malformed envelope, payload or key certificate")]
    Format,
    #[error("untrusted signature")]
    Signature,
    #[error("key revoked or not authorized for payload type")]
    Usage,
    #[error("outside validity period")]
    Time,
    #[error("unexpected target")]
    Target,
    #[error("bundle version did not increase")]
    Rollback,
}

fn signed_message(kind: PayloadType, payload: &[u8]) -> Vec<u8> {
    [
        b"NAL/1/".as_slice(),
        &(kind as u16).to_be_bytes(),
        &[0],
        payload,
    ]
    .concat()
}
fn cert_message(bytes: &[u8]) -> Vec<u8> {
    [b"NAL/1/KeyCert\0".as_slice(), bytes].concat()
}
pub fn certify(root: &SigningKey, cert: &KeyCert) -> SignedKeyCert {
    let certificate = cert.encode_to_vec();
    let signature = root.sign(&cert_message(&certificate)).to_bytes().to_vec();
    SignedKeyCert {
        certificate,
        signature,
    }
}
pub fn sign_bundle(key: &SigningKey, cert: &SignedKeyCert, bundle: &Bundle) -> SignedEnvelope {
    sign(key, cert, PayloadType::Bundle, bundle.encode_to_vec())
}
pub fn sign_time_token(
    key: &SigningKey,
    cert: &SignedKeyCert,
    token: &TimeToken,
) -> SignedEnvelope {
    sign(key, cert, PayloadType::TimeToken, token.encode_to_vec())
}
fn sign(
    key: &SigningKey,
    cert: &SignedKeyCert,
    kind: PayloadType,
    payload: Vec<u8>,
) -> SignedEnvelope {
    let signature = key
        .sign(&signed_message(kind, &payload))
        .to_bytes()
        .to_vec();
    SignedEnvelope {
        magic: "NALENV1".into(),
        r#type: kind as i32,
        payload,
        key_cert: cert.encode_to_vec(),
        signature,
    }
}
pub struct Trust<'a> {
    pub roots: &'a [VerifyingKey],
    pub revoked_key_ids: &'a [String],
    pub trusted_unix_seconds: i64,
}
fn authenticate(env: &SignedEnvelope, trust: &Trust, kind: PayloadType) -> Result<(), Error> {
    if env.magic != "NALENV1" || env.r#type != kind as i32 || env.encoded_len() > 4 * 1024 * 1024 {
        return Err(Error::Format);
    }
    let signed = SignedKeyCert::decode(env.key_cert.as_slice()).map_err(|_| Error::Format)?;
    let cert_sig = Signature::from_slice(&signed.signature).map_err(|_| Error::Signature)?;
    let msg = cert_message(&signed.certificate);
    if !trust
        .roots
        .iter()
        .any(|key| key.verify_strict(&msg, &cert_sig).is_ok())
    {
        return Err(Error::Signature);
    }
    let cert = KeyCert::decode(signed.certificate.as_slice()).map_err(|_| Error::Format)?;
    if cert.key_id.is_empty()
        || trust.revoked_key_ids.contains(&cert.key_id)
        || cert.usages != [env.r#type]
    {
        return Err(Error::Usage);
    }
    let now = trust.trusted_unix_seconds;
    if !(cert.not_before..=cert.not_after).contains(&now) {
        return Err(Error::Time);
    }
    let key = VerifyingKey::try_from(cert.public_key.as_slice()).map_err(|_| Error::Format)?;
    let signature = Signature::from_slice(&env.signature).map_err(|_| Error::Signature)?;
    key.verify_strict(&signed_message(kind, &env.payload), &signature)
        .map_err(|_| Error::Signature)?;
    Ok(())
}
/// The caller consumes the outstanding challenge after success.
pub fn verify_time_token(
    env: &SignedEnvelope,
    trust: &Trust,
    host: &str,
    challenge: &[u8],
) -> Result<TimeToken, Error> {
    authenticate(env, trust, PayloadType::TimeToken)?;
    let t = TimeToken::decode(env.payload.as_slice()).map_err(|_| Error::Format)?;
    if host.is_empty() || t.host_id != host || challenge.is_empty() || t.nonce != challenge {
        return Err(Error::Target);
    }
    if !(t.server_time..=t.expires_at).contains(&trust.trusted_unix_seconds) {
        return Err(Error::Time);
    }
    Ok(t)
}
pub fn verify_bundle(
    env: &SignedEnvelope,
    trust: &Trust,
    group: &str,
    highest: u64,
) -> Result<Bundle, Error> {
    authenticate(env, trust, PayloadType::Bundle)?;
    let now = trust.trusted_unix_seconds;
    let bundle = Bundle::decode(env.payload.as_slice()).map_err(|_| Error::Format)?;
    if group.is_empty() || bundle.host_group_id != group {
        return Err(Error::Target);
    }
    if bundle.version <= highest {
        return Err(Error::Rollback);
    }
    if !(bundle.issued_at..=bundle.expires_at).contains(&now) {
        return Err(Error::Time);
    }
    Ok(bundle)
}
/// The previous digest is included in the protobuf. Clear only the self-referential field.
pub fn batch_digest(batch: &EventBatch) -> [u8; 32] {
    let mut unsigned = batch.clone();
    unsigned.batch_hash.clear();
    Sha256::digest(unsigned.encode_to_vec()).into()
}

mod m2;
pub use m2::*;
mod revocations;
pub use revocations::*;
