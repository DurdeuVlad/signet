use std::{
    collections::{HashMap, HashSet},
    fs::File,
    path::Path,
};

use caseless::Caseless;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

use crate::{
    file_hash::{HashError, hash_path_identity},
    local_boundary::{
        BoundaryError, FileObjectIdentity, file_object_identity, open_read_only, open_write_parent,
        parse_path,
    },
    plan::{Parameter, is_sha256_hex, valid_key, valid_text},
};

pub const MAX_BATCH_MANIFEST_BYTES: usize = 128 * 1024;
pub const MAX_BATCH_ITEMS: usize = 100;
pub const BATCH_SCHEMA_VERSION: &str = "1.0";
const OPERATION: &str = "pdf-sign";

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BatchManifest {
    pub batch_id: String,
    pub items: Vec<BatchItem>,
    pub on_error: String,
    pub schema_version: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BatchItem {
    pub certificate_sha256: String,
    pub input_path: String,
    pub input_sha256: String,
    pub item_id: String,
    pub operation: String,
    pub output_path: String,
    #[serde(default)]
    pub parameters: Vec<Parameter>,
    pub profile: String,
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct BatchItemPreview {
    pub certificate_sha256: String,
    pub input_path: String,
    pub input_sha256: String,
    pub item_id: String,
    pub operation: String,
    pub output_path: String,
    pub profile: String,
    pub readiness: &'static str,
}

#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct BatchPreview {
    pub batch_id: String,
    pub execution_authorization: &'static str,
    pub item_count: usize,
    pub items: Vec<BatchItemPreview>,
    pub manifest_sha256: String,
    pub network_access: bool,
    pub on_error: String,
    pub persistent_write: bool,
    pub read_scope: &'static str,
    pub token_access: bool,
    pub validation: &'static str,
}

#[derive(Debug)]
pub enum BatchPreviewError {
    Invalid(&'static str),
    Blocked(&'static str),
    Hash(HashError),
    Path(BoundaryError),
}

struct OutputDestination {
    file_name: String,
    parent_identity: FileObjectIdentity,
    // Keep the parent open so its file ID cannot be reused during comparison.
    _parent: File,
}

/// Parse and validate a manifest without filesystem drift checks — the
/// execute path revalidates per-item bindings as it runs, so destination
/// and input freshness belong to the moment of execution, not of parsing.
pub fn parse_validated_manifest(text: &str) -> Result<BatchManifest, BatchPreviewError> {
    if text.len() > MAX_BATCH_MANIFEST_BYTES {
        return Err(BatchPreviewError::Invalid("batch-manifest-too-large"));
    }
    let manifest: BatchManifest =
        serde_json::from_str(text).map_err(|_| BatchPreviewError::Invalid("invalid-input"))?;
    if manifest.schema_version != BATCH_SCHEMA_VERSION {
        return Err(BatchPreviewError::Invalid("unknown-batch-schema-version"));
    }
    validate(&manifest)?;
    Ok(manifest)
}

pub fn preview_manifest(text: &str) -> Result<BatchPreview, BatchPreviewError> {
    if text.len() > MAX_BATCH_MANIFEST_BYTES {
        return Err(BatchPreviewError::Invalid("batch-manifest-too-large"));
    }
    let manifest: BatchManifest =
        serde_json::from_str(text).map_err(|_| BatchPreviewError::Invalid("invalid-input"))?;
    if manifest.schema_version != BATCH_SCHEMA_VERSION {
        return Err(BatchPreviewError::Invalid("unknown-batch-schema-version"));
    }
    validate(&manifest)?;
    let mut destinations = Vec::new();
    let mut output_identities = HashSet::new();
    for item in &manifest.items {
        let destination = check_destination(Path::new(&item.output_path))?;
        let key = (destination.parent_identity, fold(&destination.file_name));
        if !output_identities.insert(key) {
            return Err(BatchPreviewError::Invalid("duplicate-output-identity"));
        }
        destinations.push(destination);
    }
    drop(destinations);
    let mut items = Vec::new();
    let mut input_identities = HashSet::new();
    let mut open_inputs = Vec::new();
    for item in &manifest.items {
        let input =
            hash_path_identity(Path::new(&item.input_path)).map_err(BatchPreviewError::Hash)?;
        if input.fingerprint.sha256 != item.input_sha256 {
            return Err(BatchPreviewError::Invalid("input-digest-mismatch"));
        }
        if !input_identities.insert(input.identity) {
            return Err(BatchPreviewError::Invalid("duplicate-input-identity"));
        }
        open_inputs.push(input);
        items.push(BatchItemPreview {
            certificate_sha256: item.certificate_sha256.clone(),
            input_path: item.input_path.clone(),
            input_sha256: item.input_sha256.clone(),
            item_id: item.item_id.clone(),
            operation: item.operation.clone(),
            output_path: item.output_path.clone(),
            profile: item.profile.clone(),
            readiness: "input-hash-match-output-absent",
        });
    }
    drop(open_inputs);
    let canonical = serde_json::to_string(&manifest)
        .map_err(|_| BatchPreviewError::Invalid("invalid-input"))?;
    Ok(BatchPreview {
        batch_id: manifest.batch_id,
        execution_authorization: "none",
        item_count: items.len(),
        items,
        manifest_sha256: format!("{:x}", Sha256::digest(canonical.as_bytes())),
        network_access: false,
        on_error: manifest.on_error,
        persistent_write: false,
        read_scope: "declared-inputs-only",
        token_access: false,
        validation: "manifest-schema-input-hashes-and-destinations",
    })
}

fn validate(manifest: &BatchManifest) -> Result<(), BatchPreviewError> {
    let invalid = BatchPreviewError::Invalid("invalid-input");
    if manifest.items.is_empty()
        || manifest.items.len() > MAX_BATCH_ITEMS
        || !valid_key(&manifest.batch_id, 64, b"-_")
        || !matches!(manifest.on_error.as_str(), "stop" | "continue")
    {
        return Err(invalid);
    }
    let mut item_ids = HashSet::new();
    let mut file_identities = HashMap::new();
    for item in &manifest.items {
        if item.operation != OPERATION {
            return Err(BatchPreviewError::Invalid("unsupported-batch-operation"));
        }
        for path in [&item.input_path, &item.output_path] {
            parse_path(Path::new(path)).map_err(BatchPreviewError::Path)?;
        }
        let valid_identity = valid_key(&item.item_id, 64, b"-_")
            && valid_key(&item.profile, 64, b"._-")
            && is_sha256_hex(&item.input_sha256)
            && is_sha256_hex(&item.certificate_sha256)
            && explicit_path(&item.input_path)
            && explicit_path(&item.output_path);
        let valid_parameters = item
            .parameters
            .windows(2)
            .all(|pair| pair[0].name < pair[1].name)
            && item.parameters.iter().all(|parameter| {
                valid_key(&parameter.name, 64, b"._-") && valid_text(&parameter.value)
            });
        if !valid_identity || !valid_parameters {
            return Err(invalid);
        }
        if !item_ids.insert(item.item_id.as_str()) {
            return Err(BatchPreviewError::Invalid("duplicate-item-id"));
        }
        for (path, input) in [(&item.input_path, true), (&item.output_path, false)] {
            match file_identities.insert(path_key(path), input) {
                None => {}
                Some(true) if input => {
                    return Err(BatchPreviewError::Invalid("duplicate-input-identity"));
                }
                Some(false) if !input => {
                    return Err(BatchPreviewError::Invalid("duplicate-output-identity"));
                }
                _ => return Err(BatchPreviewError::Invalid("input-output-alias")),
            }
        }
    }
    Ok(())
}

fn explicit_path(text: &str) -> bool {
    valid_text(text)
        && text
            .split(['\\', '/'])
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

fn path_key(path: &str) -> String {
    fold(&path.replace('/', "\\"))
}

fn fold(text: &str) -> String {
    text.chars().nfd().default_case_fold().nfd().collect()
}

fn check_destination(path: &Path) -> Result<OutputDestination, BatchPreviewError> {
    let (mut parents, final_name) = open_write_parent(path).map_err(BatchPreviewError::Path)?;
    match open_read_only(path) {
        Ok(_existing) => return Err(BatchPreviewError::Blocked("destination-exists")),
        Err(error) if error.reason == "path-not-found" => {}
        Err(error) => return Err(BatchPreviewError::Path(error)),
    }
    let parent = parents.pop().expect("volume root");
    let parent_identity = file_object_identity(&parent).map_err(BatchPreviewError::Path)?;
    let file_name =
        String::from_utf16(&final_name).map_err(|_| BatchPreviewError::Invalid("invalid-input"))?;
    Ok(OutputDestination {
        file_name,
        parent_identity,
        _parent: parent,
    })
}
