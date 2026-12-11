use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MAX_PLAN_BYTES: usize = 16 * 1024;
pub const PLAN_SCHEMA_VERSION: &str = "1.0";
const SIDE_EFFECTS: &str = "audit-record network-access read-input token-use write-output";

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CanonicalPlan {
    pub certificate_sha256: String,
    pub expected_side_effects: Vec<String>,
    pub expires_at_epoch: u32,
    pub input_identity: String,
    pub input_sha256: String,
    pub operation: String,
    pub output_identity: String,
    pub parameters: Vec<Parameter>,
    pub policy_network: String,
    pub policy_trust: String,
    pub schema_version: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Parameter {
    pub name: String,
    pub value: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlanError {
    TooLarge,
    UnknownSchema,
    Invalid,
    DigestMismatch,
}

impl PlanError {
    pub fn reason(self) -> &'static str {
        match self {
            Self::TooLarge => "plan-too-large",
            Self::UnknownSchema => "unknown-plan-schema-version",
            Self::Invalid => "invalid-plan",
            Self::DigestMismatch => "plan-digest-mismatch",
        }
    }
}

impl CanonicalPlan {
    pub fn validate(&self) -> Result<(), PlanError> {
        if self.schema_version != PLAN_SCHEMA_VERSION {
            return Err(PlanError::UnknownSchema);
        }
        let fixed_fields = is_sha256_hex(&self.certificate_sha256)
            && is_sha256_hex(&self.input_sha256)
            && self.expires_at_epoch != 0
            && valid_key(&self.operation, 64, b"-");
        let identities = valid_text(&self.input_identity) && valid_text(&self.output_identity);
        let policy = matches!(self.policy_network.as_str(), "offline" | "online")
            && matches!(self.policy_trust.as_str(), "required" | "unverified");
        let effects = sorted_unique(&self.expected_side_effects)
            && self
                .expected_side_effects
                .iter()
                .all(|effect| SIDE_EFFECTS.split(' ').any(|known| known == effect));
        let parameters = self
            .parameters
            .windows(2)
            .all(|pair| pair[0].name < pair[1].name)
            && self.parameters.iter().all(|parameter| {
                valid_key(&parameter.name, 64, b"._-") && valid_text(&parameter.value)
            });
        let network_effect = self
            .expected_side_effects
            .iter()
            .any(|effect| effect == "network-access");
        let valid = fixed_fields
            && identities
            && policy
            && effects
            && parameters
            && ((self.policy_network == "online") == network_effect);
        valid.then_some(()).ok_or(PlanError::Invalid)
    }

    pub fn validate_text(
        text: &str,
        expected_digest: Option<&str>,
    ) -> Result<(String, String), PlanError> {
        if text.len() > MAX_PLAN_BYTES {
            return Err(PlanError::TooLarge);
        }
        let plan: Self = serde_json::from_str(text).map_err(|_| PlanError::Invalid)?;
        plan.validate()?;
        let canonical = serde_json::to_string(&plan).map_err(|_| PlanError::Invalid)?;
        let digest = sha256_hex(canonical.as_bytes());
        if let Some(expected) = expected_digest {
            if !is_sha256_hex(expected) {
                return Err(PlanError::Invalid);
            }
            if digest != expected {
                return Err(PlanError::DigestMismatch);
            }
        }
        Ok((canonical, digest))
    }
}

pub fn is_sha256_hex(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn valid_text(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 256
        && !text.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
                )
        })
}

pub(crate) fn valid_key(text: &str, maximum: usize, separators: &[u8]) -> bool {
    let bytes = text.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= maximum
        && bytes[0].is_ascii_lowercase()
        && bytes.iter().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || separators.contains(byte)
        })
}

fn sorted_unique(values: &[String]) -> bool {
    values.windows(2).all(|pair| pair[0] < pair[1])
}

fn sha256_hex(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}
