use crate::CoreError;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use dtp_codec::TapeArchive;
use pem::Pem;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const SIGNATURE_BUNDLE_FORMAT: &str = "dtp-sig-v1";
pub const SIGNATURE_ALGORITHM_ED25519: &str = "ed25519";
const PRIVATE_KEY_PEM_TAG: &str = "PRIVATE KEY";
const PUBLIC_KEY_PEM_TAG: &str = "DEVTAPE ED25519 PUBLIC KEY";
const DOMAIN_SEPARATOR: &[u8] = b"DTP-SIG-v1\0";
const ED25519_PUB_LEN: usize = 32;
const ED25519_SIG_LEN: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedKeypairInfo {
    pub algorithm: String,
    pub key_id: String,
    pub public_key_b64: String,
    pub private_key_path: String,
    pub public_key_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureEntry {
    pub algorithm: String,
    pub key_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub public_key_b64: String,
    pub signature_b64: String,
    pub signed_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TapeSignatureBundle {
    pub format: String,
    pub session_id: String,
    pub integrity_blake3: String,
    pub ruleset_version: String,
    pub signatures: Vec<SignatureEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyReport {
    pub valid: bool,
    pub session_id: String,
    pub integrity_blake3: String,
    pub ruleset_version: String,
    pub integrity_verified: bool,
    pub signature_verified: bool,
    pub trusted_key_matched: Option<bool>,
    pub signer_key_ids: Vec<String>,
}

fn now_wall_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

/// Computes the deterministic short key identifier (`ed25519:<12-hex>`) from raw 32-byte public key material.
pub fn key_id_from_public_bytes(pub_bytes: &[u8]) -> String {
    let hex = blake3::hash(pub_bytes).to_hex();
    format!("ed25519:{}", &hex[..12])
}

/// Builds the canonical length-prefixed domain-separated signing message for a verified `TapeArchive`.
pub fn canonical_signing_message(archive: &TapeArchive) -> Vec<u8> {
    let mut msg = Vec::from(DOMAIN_SEPARATOR);
    let redacted_str = archive.manifest.redaction.redacted_count.to_string();
    let fields: [&str; 5] = [
        &archive.manifest.spec_version,
        &archive.manifest.session_id,
        &archive.manifest.redaction.ruleset_version,
        &redacted_str,
        &archive.integrity_blake3,
    ];
    for field in fields {
        let len = u32::try_from(field.len()).unwrap_or(u32::MAX);
        msg.extend_from_slice(&len.to_be_bytes());
        msg.extend_from_slice(field.as_bytes());
    }
    msg
}

/// Generates a new Ed25519 signing keypair and writes PEM files (`0600` for private key on Unix).
pub fn generate_ed25519_keypair_files(
    private_key_path: &Path,
    public_key_path: &Path,
    force: bool,
) -> Result<GeneratedKeypairInfo, CoreError> {
    if !force {
        if private_key_path.exists() {
            return Err(CoreError::Provenance(format!(
                "refusing to overwrite existing private key {} (pass --force to overwrite)",
                private_key_path.display()
            )));
        }
        if public_key_path.exists() {
            return Err(CoreError::Provenance(format!(
                "refusing to overwrite existing public key {} (pass --force to overwrite)",
                public_key_path.display()
            )));
        }
    }

    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| CoreError::Provenance("failed to generate Ed25519 PKCS#8 keypair".into()))?;
    let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| CoreError::Provenance("generated Ed25519 PKCS#8 failed validation".into()))?;
    let pub_bytes = key_pair.public_key().as_ref();
    let key_id = key_id_from_public_bytes(pub_bytes);
    let public_key_b64 = BASE64_STD.encode(pub_bytes);

    let priv_pem = pem::encode(&Pem::new(PRIVATE_KEY_PEM_TAG, pkcs8.as_ref().to_vec()));
    let pub_pem = pem::encode(&Pem::new(PUBLIC_KEY_PEM_TAG, pub_bytes.to_vec()));

    if let Some(parent) = private_key_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)?;
    }
    if let Some(parent) = public_key_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)?;
    }

    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(private_key_path)?;
        file.write_all(priv_pem.as_bytes())?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(private_key_path, fs::Permissions::from_mode(0o600))?;
        }
    }

    fs::write(public_key_path, pub_pem.as_bytes())?;

    Ok(GeneratedKeypairInfo {
        algorithm: SIGNATURE_ALGORITHM_ED25519.into(),
        key_id,
        public_key_b64,
        private_key_path: private_key_path.display().to_string(),
        public_key_path: public_key_path.display().to_string(),
    })
}

fn parse_private_key_pem(pem_str: &str) -> Result<Ed25519KeyPair, CoreError> {
    let parsed = pem::parse(pem_str)
        .map_err(|e| CoreError::Provenance(format!("invalid private key PEM: {e}")))?;
    if parsed.tag() != PRIVATE_KEY_PEM_TAG {
        return Err(CoreError::Provenance(format!(
            "unexpected private key PEM tag '{}' (expected '{PRIVATE_KEY_PEM_TAG}')",
            parsed.tag()
        )));
    }
    Ed25519KeyPair::from_pkcs8(parsed.contents())
        .map_err(|_| CoreError::Provenance("invalid Ed25519 PKCS#8 private key".into()))
}

fn parse_public_key_pem(pem_str: &str) -> Result<Vec<u8>, CoreError> {
    let parsed = pem::parse(pem_str)
        .map_err(|e| CoreError::Provenance(format!("invalid public key PEM: {e}")))?;
    if parsed.tag() != PUBLIC_KEY_PEM_TAG && parsed.tag() != "PUBLIC KEY" {
        return Err(CoreError::Provenance(format!(
            "unexpected public key PEM tag '{}' (expected '{PUBLIC_KEY_PEM_TAG}')",
            parsed.tag()
        )));
    }
    let bytes = parsed.contents();
    if bytes.len() == ED25519_PUB_LEN {
        return Ok(bytes.to_vec());
    }
    // Also tolerate 44-byte SPKI Ed25519 DER (`302a300506032b6570032100` + 32-byte key).
    const SPKI_ED25519_PREFIX: [u8; 12] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    if bytes.len() == 44 && bytes.starts_with(&SPKI_ED25519_PREFIX) {
        return Ok(bytes[12..].to_vec());
    }
    Err(CoreError::Provenance(format!(
        "invalid Ed25519 public key length {} (expected 32 bytes)",
        bytes.len()
    )))
}

fn verify_in_memory_archive_integrity(archive: &TapeArchive) -> Result<(), CoreError> {
    if !archive.manifest.redaction.local_map_excluded {
        return Err(CoreError::Codec(dtp_codec::CodecError::LocalMapNotExcluded));
    }
    let recomputed = TapeArchive::new(archive.manifest.clone(), archive.events.clone())?;
    if recomputed.integrity_blake3 != archive.integrity_blake3 {
        return Err(CoreError::Codec(dtp_codec::CodecError::IntegrityMismatch));
    }
    Ok(())
}

/// Signs a verified `TapeArchive` with an Ed25519 private key PEM, merging into an existing
/// multi-signer `TapeSignatureBundle` when provided.
pub fn sign_archive(
    archive: &TapeArchive,
    private_key_pem: &str,
    label: Option<String>,
    existing: Option<&TapeSignatureBundle>,
) -> Result<TapeSignatureBundle, CoreError> {
    verify_in_memory_archive_integrity(archive)?;
    let key_pair = parse_private_key_pem(private_key_pem)?;
    let pub_bytes = key_pair.public_key().as_ref();
    let key_id = key_id_from_public_bytes(pub_bytes);
    let msg = canonical_signing_message(archive);
    let sig = key_pair.sign(&msg);

    let entry = SignatureEntry {
        algorithm: SIGNATURE_ALGORITHM_ED25519.into(),
        key_id: key_id.clone(),
        label,
        public_key_b64: BASE64_STD.encode(pub_bytes),
        signature_b64: BASE64_STD.encode(sig.as_ref()),
        signed_at_ms: now_wall_ms(),
    };

    let mut signatures = Vec::new();
    if let Some(prev) = existing {
        if prev.format == SIGNATURE_BUNDLE_FORMAT
            && prev.integrity_blake3 == archive.integrity_blake3
            && prev.session_id == archive.manifest.session_id
            && prev.ruleset_version == archive.manifest.redaction.ruleset_version
        {
            signatures.extend(
                prev.signatures
                    .iter()
                    .filter(|s| s.key_id != key_id)
                    .cloned(),
            );
        }
    }
    signatures.push(entry);

    Ok(TapeSignatureBundle {
        format: SIGNATURE_BUNDLE_FORMAT.into(),
        session_id: archive.manifest.session_id.clone(),
        integrity_blake3: archive.integrity_blake3.clone(),
        ruleset_version: archive.manifest.redaction.ruleset_version.clone(),
        signatures,
    })
}

/// Verifies a `TapeArchive`'s Blake3 integrity and optional detached Ed25519 `TapeSignatureBundle`.
pub fn verify_archive_provenance(
    archive: &TapeArchive,
    bundle: Option<&TapeSignatureBundle>,
    trusted_public_key_pem: Option<&str>,
    require_signature: bool,
) -> Result<VerifyReport, CoreError> {
    verify_in_memory_archive_integrity(archive)?;

    let trusted_pub = trusted_public_key_pem
        .map(parse_public_key_pem)
        .transpose()?;

    let Some(bundle) = bundle else {
        if require_signature || trusted_pub.is_some() {
            return Err(CoreError::Provenance(
                "signature bundle required but missing".into(),
            ));
        }
        return Ok(VerifyReport {
            valid: true,
            session_id: archive.manifest.session_id.clone(),
            integrity_blake3: archive.integrity_blake3.clone(),
            ruleset_version: archive.manifest.redaction.ruleset_version.clone(),
            integrity_verified: true,
            signature_verified: false,
            trusted_key_matched: None,
            signer_key_ids: Vec::new(),
        });
    };

    if bundle.format != SIGNATURE_BUNDLE_FORMAT {
        return Err(CoreError::Provenance(format!(
            "unsupported signature bundle format '{}'",
            bundle.format
        )));
    }
    if bundle.integrity_blake3 != archive.integrity_blake3 {
        return Err(CoreError::Provenance(
            "signature bundle integrity_blake3 does not match archive".into(),
        ));
    }
    if bundle.session_id != archive.manifest.session_id {
        return Err(CoreError::Provenance(
            "signature bundle session_id does not match archive".into(),
        ));
    }
    if bundle.ruleset_version != archive.manifest.redaction.ruleset_version {
        return Err(CoreError::Provenance(
            "signature bundle ruleset_version does not match archive".into(),
        ));
    }
    if bundle.signatures.is_empty() {
        return Err(CoreError::Provenance(
            "signature bundle contains zero signatures".into(),
        ));
    }

    let msg = canonical_signing_message(archive);
    let mut signer_key_ids = Vec::with_capacity(bundle.signatures.len());
    let mut matched_trusted = false;

    for sig_entry in &bundle.signatures {
        if sig_entry.algorithm != SIGNATURE_ALGORITHM_ED25519 {
            return Err(CoreError::Provenance(format!(
                "unsupported signature algorithm '{}'",
                sig_entry.algorithm
            )));
        }
        let pub_bytes = BASE64_STD
            .decode(sig_entry.public_key_b64.trim())
            .map_err(|e| CoreError::Provenance(format!("invalid public_key_b64: {e}")))?;
        if pub_bytes.len() != ED25519_PUB_LEN {
            return Err(CoreError::Provenance(format!(
                "invalid Ed25519 public key length {}",
                pub_bytes.len()
            )));
        }
        let expected_id = key_id_from_public_bytes(&pub_bytes);
        if sig_entry.key_id != expected_id {
            return Err(CoreError::Provenance(format!(
                "signature key_id '{}' does not match public key digest '{expected_id}'",
                sig_entry.key_id
            )));
        }
        let sig_bytes = BASE64_STD
            .decode(sig_entry.signature_b64.trim())
            .map_err(|e| CoreError::Provenance(format!("invalid signature_b64: {e}")))?;
        if sig_bytes.len() != ED25519_SIG_LEN {
            return Err(CoreError::Provenance(format!(
                "invalid Ed25519 signature length {}",
                sig_bytes.len()
            )));
        }
        UnparsedPublicKey::new(&ED25519, &pub_bytes)
            .verify(&msg, &sig_bytes)
            .map_err(|_| {
                CoreError::Provenance(format!(
                    "Ed25519 signature verification failed for signer {}",
                    sig_entry.key_id
                ))
            })?;
        if trusted_pub.as_deref() == Some(pub_bytes.as_slice()) {
            matched_trusted = true;
        }
        signer_key_ids.push(sig_entry.key_id.clone());
    }

    if trusted_pub.is_some() && !matched_trusted {
        return Err(CoreError::Provenance(
            "archive signatures are valid, but none match the specified trusted public key".into(),
        ));
    }

    Ok(VerifyReport {
        valid: true,
        session_id: archive.manifest.session_id.clone(),
        integrity_blake3: archive.integrity_blake3.clone(),
        ruleset_version: archive.manifest.redaction.ruleset_version.clone(),
        integrity_verified: true,
        signature_verified: true,
        trusted_key_matched: trusted_pub.map(|_| matched_trusted),
        signer_key_ids,
    })
}
