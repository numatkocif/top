use crate::PROTOCOL_VERSION;
use anyhow::{Context, ensure};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

/// Program identifier for new Top Relay release manifests.
pub const RELAY_PROGRAM: &str = "top-relay";
/// V1.0 program identifier retained for signed releases and one-time bridge releases.
pub const LEGACY_RELAY_PROGRAM: &str = "proxy-agent";

const MAX_RELEASE_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseManifest {
    pub program: String,
    pub platform: String,
    pub version: String,
    pub size: u64,
    pub sha256: String,
    pub protocol_version: u16,
}

impl ReleaseManifest {
    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            matches!(self.program.as_str(), RELAY_PROGRAM | LEGACY_RELAY_PROGRAM),
            "invalid release program"
        );
        ensure!(self.platform == "x86_64-linux", "invalid release platform");
        ensure!(
            self.protocol_version == PROTOCOL_VERSION,
            "unsupported release protocol"
        );
        ensure!(
            (1..=MAX_RELEASE_BYTES).contains(&self.size),
            "invalid release size"
        );
        ensure!(
            !self.version.is_empty()
                && self.version.len() <= 64
                && self
                    .version
                    .bytes()
                    .next()
                    .is_some_and(|value| value.is_ascii_digit())
                && self
                    .version
                    .bytes()
                    .all(|value| value.is_ascii_alphanumeric() || b".+-".contains(&value)),
            "invalid release version"
        );
        self.expected_hash()?;
        Ok(())
    }

    pub fn canonical_bytes(&self) -> anyhow::Result<Vec<u8>> {
        self.validate()?;
        // The original program identifier is part of the Ed25519 signature.
        Ok(serde_json::to_vec(self)?)
    }

    pub fn verify_signature(&self, signature: &str, key: &[u8; 32]) -> anyhow::Result<()> {
        ensure!(signature.len() == 128, "invalid release signature length");
        let key = VerifyingKey::from_bytes(key).context("invalid release verification key")?;
        let signature =
            Signature::from_slice(&hex::decode(signature)?).context("invalid release signature")?;
        key.verify_strict(&self.canonical_bytes()?, &signature)
            .context("release signature did not verify")
    }

    pub fn verify_sha256(&self, actual: &[u8; 32]) -> anyhow::Result<()> {
        let expected = self.expected_hash()?;
        ensure!(
            bool::from(expected.ct_eq(actual)),
            "release hash did not match"
        );
        Ok(())
    }

    fn expected_hash(&self) -> anyhow::Result<[u8; 32]> {
        ensure!(self.sha256.len() == 64, "invalid release digest length");
        let mut digest = [0; 32];
        hex::decode_to_slice(&self.sha256, &mut digest).context("invalid release digest")?;
        Ok(digest)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpgradeOutcome {
    pub accepted: bool,
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    const V1_0_MANIFEST: &[u8] = concat!(
        r#"{"program":"proxy-agent","platform":"x86_64-linux","version":"1.0.0","size":2,"#,
        r#""sha256":"0404040404040404040404040404040404040404040404040404040404040404","protocol_version":1}"#,
    )
    .as_bytes();

    #[test]
    fn verified_release_refuses_manifest_and_binary_changes() {
        let signer = SigningKey::from_bytes(&[11; 32]);
        let mut manifest = ReleaseManifest {
            program: "top-relay".into(),
            platform: "x86_64-linux".into(),
            version: "1.0.1".into(),
            size: 2,
            sha256: hex::encode([4; 32]),
            protocol_version: 1,
        };
        let signature = hex::encode(signer.sign(&manifest.canonical_bytes().unwrap()).to_bytes());
        let root = signer.verifying_key().to_bytes();
        assert!(manifest.verify_signature(&signature, &root).is_ok());
        assert!(manifest.verify_sha256(&[4; 32]).is_ok());
        assert!(manifest.verify_sha256(&[5; 32]).is_err());
        manifest.version = "1.0.2".into();
        assert!(manifest.verify_signature(&signature, &root).is_err());
    }

    #[test]
    fn accepts_v1_0_signature_only_with_its_original_program_id() {
        let signer = SigningKey::from_bytes(&[11; 32]);
        let signature = hex::encode(signer.sign(V1_0_MANIFEST).to_bytes());
        let root = signer.verifying_key().to_bytes();
        let mut manifest: ReleaseManifest = serde_json::from_slice(V1_0_MANIFEST).unwrap();
        assert_eq!(manifest.canonical_bytes().unwrap(), V1_0_MANIFEST);
        assert!(manifest.verify_signature(&signature, &root).is_ok());

        manifest.program = "top-relay".into();
        assert!(manifest.verify_signature(&signature, &root).is_err());
    }

    #[test]
    fn rejects_valid_signatures_for_other_programs() {
        let signer = SigningKey::from_bytes(&[11; 32]);
        let root = signer.verifying_key().to_bytes();
        let mut manifest: ReleaseManifest = serde_json::from_slice(V1_0_MANIFEST).unwrap();
        for program in ["top", "unknown-program", "Top Relay", "PROXY-AGENT"] {
            manifest.program = program.into();
            let bytes = serde_json::to_vec(&manifest).unwrap();
            let signature = hex::encode(signer.sign(&bytes).to_bytes());
            assert!(manifest.verify_signature(&signature, &root).is_err());
        }
    }
}
