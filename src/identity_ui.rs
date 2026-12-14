use std::{fmt::Write, io::IsTerminal, path::Path};

use crate::identity::{self, CatalogError};

const INTRO: &str = "Signet private identity setup.\r\nDisplay names are visible to agents. Use non-sensitive labels.\r\nStop if the screen is being shared or recorded; Signet does not detect that.\r\nInput is hidden. Press Enter to continue.";
const MENU: &str = "Choose: n=new identity, r=rename, f=set private field, l=link token, u=unlink token, p=save token PIN, x=remove token PIN, d=delete identity, q=finish: ";

pub fn run(directory: &Path) -> Result<(), CatalogError> {
    if !std::io::stdin().is_terminal() {
        return Err(CatalogError::ConsoleUnavailable);
    }
    run_with_prompt(directory, &mut |prompt| {
        rpassword::prompt_password(prompt).map_err(|_| CatalogError::ConsoleUnavailable)
    })
}

fn run_with_prompt<F>(directory: &Path, prompt: &mut F) -> Result<(), CatalogError>
where
    F: FnMut(&str) -> Result<String, CatalogError>,
{
    prompt(INTRO)?;
    loop {
        match prompt(MENU)?.trim() {
            "n" | "N" => create_identity(directory, prompt)?,
            "r" | "R" => rename_identity(directory, prompt)?,
            "f" | "F" => set_field(directory, prompt)?,
            "l" | "L" => link_token(directory, prompt)?,
            "u" | "U" => unlink_token(directory, prompt)?,
            "p" | "P" => save_pin(directory, prompt)?,
            "x" | "X" => remove_pin(directory, prompt)?,
            "d" | "D" => delete_identity(directory, prompt)?,
            "q" | "Q" => return Ok(()),
            _ => note(prompt, "Unsupported choice. Nothing was changed.")?,
        }
    }
}

fn create_identity<F>(directory: &Path, prompt: &mut F) -> Result<(), CatalogError>
where
    F: FnMut(&str) -> Result<String, CatalogError>,
{
    let name = prompt("New agent-visible display name (hidden; empty cancels): ")?;
    if name.is_empty() {
        return Ok(());
    }
    match identity::create(directory, &name) {
        Ok(_) => note(
            prompt,
            "Identity saved. Its name and opaque ID are visible to agents.",
        ),
        Err(CatalogError::InvalidName) => note(
            prompt,
            "Invalid name. Use 1-80 characters without controls or bidirectional marks. Nothing was saved.",
        ),
        Err(CatalogError::DuplicateName) => note(
            prompt,
            "That normalized display name already exists. Nothing was saved.",
        ),
        Err(CatalogError::Busy) => note(
            prompt,
            "The identity catalog is busy. Nothing was saved; try again.",
        ),
        Err(error) => Err(error),
    }
}

fn rename_identity<F>(directory: &Path, prompt: &mut F) -> Result<(), CatalogError>
where
    F: FnMut(&str) -> Result<String, CatalogError>,
{
    let entries = identity::list(directory)?;
    if entries.is_empty() {
        return note(prompt, "No identities exist. Nothing was changed.");
    }
    let mut menu = String::from("Select an identity number to rename (hidden; empty cancels):\r\n");
    for (index, entry) in entries.iter().enumerate() {
        write!(menu, "{}. {}\r\n", index + 1, entry.name).expect("writing to a string");
    }
    let choice = prompt(&menu)?;
    if choice.is_empty() {
        return Ok(());
    }
    let number = choice.trim().parse::<usize>().unwrap_or(0);
    if number == 0 || number > entries.len() {
        return note(prompt, "Invalid identity number. Nothing was changed.");
    }
    let id = entries[number - 1].id.clone();
    let name = prompt("Replacement agent-visible display name (hidden; empty cancels): ")?;
    if name.is_empty() {
        return Ok(());
    }
    match identity::rename(directory, &id, &name) {
        Ok(_) => note(prompt, "Identity renamed. Its opaque ID did not change."),
        Err(CatalogError::InvalidName) => note(
            prompt,
            "Invalid name. Use 1-80 characters without controls or bidirectional marks. Nothing was changed.",
        ),
        Err(CatalogError::DuplicateName) => note(
            prompt,
            "That normalized display name already exists. Nothing was changed.",
        ),
        Err(CatalogError::IdentityNotFound) => note(
            prompt,
            "The selected identity no longer exists. Nothing was changed.",
        ),
        Err(CatalogError::Busy) => note(
            prompt,
            "The identity catalog is busy. Nothing was changed; try again.",
        ),
        Err(error) => Err(error),
    }
}

fn set_field<F>(directory: &Path, prompt: &mut F) -> Result<(), CatalogError>
where
    F: FnMut(&str) -> Result<String, CatalogError>,
{
    let entries = identity::list(directory)?;
    if entries.is_empty() {
        return note(prompt, "No identities exist yet. Create one first.");
    }
    // Render the same numbered menu as rename: a blind number invites
    // enrolling a secret onto the wrong identity.
    let mut menu = String::from(
        "Select an identity number for the private field (hidden; empty cancels):\r\n",
    );
    for (index, entry) in entries.iter().enumerate() {
        write!(menu, "{}. {}\r\n", index + 1, entry.name).expect("writing to a string");
    }
    let choice = prompt(&menu)?;
    if choice.is_empty() {
        return Ok(());
    }
    let Ok(index) = choice.trim().parse::<usize>() else {
        return note(prompt, "Not a number. Nothing was changed.");
    };
    let Some(entry) = index.checked_sub(1).and_then(|zero| entries.get(zero)) else {
        return note(prompt, "No identity with that number. Nothing was changed.");
    };
    let key = prompt("Field key, letters/digits/dash only (hidden; empty cancels): ")?;
    if key.is_empty() {
        return Ok(());
    }
    let value = prompt("Private value (hidden; empty cancels without saving): ")?;
    if value.is_empty() {
        return note(prompt, "Empty value. Nothing was saved.");
    }
    let mut vault = match crate::vault::load(directory) {
        Ok(vault) => vault,
        Err(crate::vault::VaultError::Corrupt) => {
            return note(
                prompt,
                "The private vault is corrupted or no longer readable under this account. Nothing was changed; the original file was left untouched. Recovery requires restoring a good copy under the same Windows account.",
            );
        }
        Err(_) => {
            return note(
                prompt,
                "The private vault is unavailable. Nothing was saved.",
            );
        }
    };
    if let Err(error) = vault.set_field(&entry.id, &key, &value) {
        return note(
            prompt,
            match error {
                crate::vault::VaultError::InvalidField => {
                    "Invalid field key or oversized value. Nothing was saved."
                }
                _ => "The value could not be stored. Nothing was saved.",
            },
        );
    }
    match vault.save() {
        Ok(()) => note(
            prompt,
            "Private field stored encrypted under this Windows account.",
        ),
        Err(_) => note(prompt, "The vault could not be written. Nothing was saved."),
    }
}

fn note<F>(prompt: &mut F, text: &str) -> Result<(), CatalogError>
where
    F: FnMut(&str) -> Result<String, CatalogError>,
{
    prompt(&format!("{text}\r\nPress Enter to continue."))?;
    Ok(())
}

fn open_vault<F>(
    directory: &Path,
    prompt: &mut F,
) -> Result<Option<crate::vault::Vault>, CatalogError>
where
    F: FnMut(&str) -> Result<String, CatalogError>,
{
    match crate::vault::load(directory) {
        Ok(vault) => Ok(Some(vault)),
        Err(crate::vault::VaultError::Corrupt) => {
            note(
                prompt,
                "The private vault is corrupted or no longer readable under this account. Nothing was changed; the original file was left untouched. Recovery requires restoring a good copy under the same account.",
            )?;
            Ok(None)
        }
        Err(_) => {
            note(
                prompt,
                "The private vault is unavailable. Nothing was changed.",
            )?;
            Ok(None)
        }
    }
}

fn pick_identity<F>(
    directory: &Path,
    prompt: &mut F,
    action: &str,
) -> Result<Option<identity::IdentityEntry>, CatalogError>
where
    F: FnMut(&str) -> Result<String, CatalogError>,
{
    let entries = identity::list(directory)?;
    if entries.is_empty() {
        note(prompt, "No identities exist. Nothing was changed.")?;
        return Ok(None);
    }
    let mut menu = format!("Select an identity number to {action} (hidden; empty cancels):\r\n");
    for (index, entry) in entries.iter().enumerate() {
        write!(menu, "{}. {}\r\n", index + 1, entry.name).expect("writing to a string");
    }
    let choice = prompt(&menu)?;
    if choice.is_empty() {
        return Ok(None);
    }
    let Ok(index) = choice.trim().parse::<usize>() else {
        note(prompt, "Not a number. Nothing was changed.")?;
        return Ok(None);
    };
    match index.checked_sub(1).and_then(|zero| entries.get(zero)) {
        Some(entry) => Ok(Some(entry.clone())),
        None => {
            note(prompt, "No identity with that number. Nothing was changed.")?;
            Ok(None)
        }
    }
}

fn pick_token<F>(
    vault: &crate::vault::Vault,
    prompt: &mut F,
    action: &str,
) -> Result<Option<String>, CatalogError>
where
    F: FnMut(&str) -> Result<String, CatalogError>,
{
    let ids = vault.token_ids();
    if ids.is_empty() {
        note(prompt, "No tokens are enrolled yet. Link one first.")?;
        return Ok(None);
    }
    let mut menu = format!("Select a token number to {action} (hidden; empty cancels):\r\n");
    for (index, id) in ids.iter().enumerate() {
        if let Some((selector, provider)) = vault.token_summary(id) {
            write!(
                menu,
                "{}. {}... ({}, {})\r\n",
                index + 1,
                selector.chars().take(12).collect::<String>(),
                provider,
                if vault.has_pin(id) {
                    "PIN saved"
                } else {
                    "no PIN"
                }
            )
            .expect("writing to a string");
        }
    }
    let choice = prompt(&menu)?;
    if choice.is_empty() {
        return Ok(None);
    }
    let Ok(index) = choice.trim().parse::<usize>() else {
        note(prompt, "Not a number. Nothing was changed.")?;
        return Ok(None);
    };
    match index.checked_sub(1).and_then(|zero| ids.get(zero)) {
        Some(id) => Ok(Some(id.clone())),
        None => {
            note(prompt, "No token with that number. Nothing was changed.")?;
            Ok(None)
        }
    }
}

fn save_vault<F>(
    vault: &mut crate::vault::Vault,
    prompt: &mut F,
    success: &'static str,
) -> Result<(), CatalogError>
where
    F: FnMut(&str) -> Result<String, CatalogError>,
{
    match vault.save() {
        Ok(()) => note(prompt, success),
        Err(_) => note(prompt, "The vault could not be written. Nothing was saved."),
    }
}

fn link_token<F>(directory: &Path, prompt: &mut F) -> Result<(), CatalogError>
where
    F: FnMut(&str) -> Result<String, CatalogError>,
{
    let Some(entry) = pick_identity(directory, prompt, "link to a token")? else {
        return Ok(());
    };
    let fixture = prompt("Token fixture path (hidden; empty cancels): ")?;
    if fixture.is_empty() {
        return Ok(());
    }
    let fingerprint =
        prompt("Certificate SHA-256 fingerprint, 64 lowercase hex (hidden; empty cancels): ")?;
    if fingerprint.is_empty() {
        return Ok(());
    }
    let selector_input =
        prompt("Optional token selector, 64 lowercase hex (hidden; empty for none): ")?;
    let selector = if selector_input.is_empty() {
        None
    } else {
        Some(selector_input.trim().to_string())
    };
    let selection = match crate::token::select_fixture(
        std::path::Path::new(fixture.trim()),
        fingerprint.trim(),
        selector.as_deref(),
    ) {
        Ok(report) => report,
        Err(_) => {
            return note(
                prompt,
                "The certificate did not resolve to exactly one token and key. Check the fingerprint and selector. Nothing was changed.",
            );
        }
    };
    let Some(mut vault) = open_vault(directory, prompt)? else {
        return Ok(());
    };
    // Re-enrolling the same physical token reuses its single canonical
    // credential record; a new certificate is explicitly permitted on it.
    let token_id = match vault.token_id_for_selector(&selection.token_selector) {
        Some(existing) => {
            if vault
                .permit_certificate(&existing, &selection.certificate_fingerprint)
                .is_err()
            {
                return note(
                    prompt,
                    "The certificate could not be permitted on the token record. Nothing was changed.",
                );
            }
            existing
        }
        None => match vault.add_token(
            &selection.token_selector,
            &selection.token_label,
            std::slice::from_ref(&selection.certificate_fingerprint),
            "user",
        ) {
            Ok(id) => id,
            Err(_) => {
                return note(
                    prompt,
                    "The token record could not be created. Nothing was changed.",
                );
            }
        },
    };
    if vault.link(&entry.id, &token_id).is_err() {
        return note(
            prompt,
            "The link could not be created. Nothing was changed.",
        );
    }
    save_vault(
        &mut vault,
        prompt,
        "Token linked. The association is private and grants no authority by itself.",
    )
}

fn unlink_token<F>(directory: &Path, prompt: &mut F) -> Result<(), CatalogError>
where
    F: FnMut(&str) -> Result<String, CatalogError>,
{
    let Some(entry) = pick_identity(directory, prompt, "unlink from a token")? else {
        return Ok(());
    };
    let Some(mut vault) = open_vault(directory, prompt)? else {
        return Ok(());
    };
    let links = vault.linked_tokens(&entry.id);
    if links.is_empty() {
        return note(
            prompt,
            "That identity has no linked tokens. Nothing was changed.",
        );
    }
    let mut menu =
        String::from("Select a linked token number to unlink (hidden; empty cancels):\r\n");
    for (index, id) in links.iter().enumerate() {
        if let Some((selector, provider)) = vault.token_summary(id) {
            write!(
                menu,
                "{}. {}... ({})\r\n",
                index + 1,
                selector.chars().take(12).collect::<String>(),
                provider
            )
            .expect("writing to a string");
        }
    }
    let choice = prompt(&menu)?;
    if choice.is_empty() {
        return Ok(());
    }
    let Ok(index) = choice.trim().parse::<usize>() else {
        return note(prompt, "Not a number. Nothing was changed.");
    };
    let Some(token_id) = index.checked_sub(1).and_then(|zero| links.get(zero)) else {
        return note(
            prompt,
            "No linked token with that number. Nothing was changed.",
        );
    };
    let confirm = prompt(
        "Unlinking removes only this one association; the token record, its saved PIN and other identities are preserved. Type YES to confirm: ",
    )?;
    if confirm.trim() != "YES" {
        return note(prompt, "Not confirmed. Nothing was changed.");
    }
    if vault.unlink(&entry.id, token_id).is_err() {
        return note(
            prompt,
            "The link could not be removed. Nothing was changed.",
        );
    }
    save_vault(
        &mut vault,
        prompt,
        "Token unlinked. The token record and its PIN are unchanged.",
    )
}

fn save_pin<F>(directory: &Path, prompt: &mut F) -> Result<(), CatalogError>
where
    F: FnMut(&str) -> Result<String, CatalogError>,
{
    let Some(mut vault) = open_vault(directory, prompt)? else {
        return Ok(());
    };
    let Some(token_id) = pick_token(&vault, prompt, "save a PIN for")? else {
        return Ok(());
    };
    let consent = prompt(
        "Saving the PIN stores it encrypted under this Windows user account. Any process running as this same user, including an agent, could potentially use it. Type YES to opt in: ",
    )?;
    if consent.trim() != "YES" {
        return note(prompt, "Not confirmed. No PIN was saved.");
    }
    let pin = prompt("Token PIN (hidden; empty cancels without saving): ")?;
    if pin.trim().is_empty() {
        return note(prompt, "Empty PIN. Nothing was saved.");
    }
    if vault.set_pin(&token_id, &pin).is_err() {
        return note(prompt, "Invalid PIN shape. Nothing was saved.");
    }
    save_vault(
        &mut vault,
        prompt,
        "PIN saved for that token record only. Real authentication remains unavailable in this version.",
    )
}

fn remove_pin<F>(directory: &Path, prompt: &mut F) -> Result<(), CatalogError>
where
    F: FnMut(&str) -> Result<String, CatalogError>,
{
    let Some(mut vault) = open_vault(directory, prompt)? else {
        return Ok(());
    };
    let Some(token_id) = pick_token(&vault, prompt, "remove the saved PIN from")? else {
        return Ok(());
    };
    let affected = vault.token_users(&token_id).len();
    let confirm = prompt(&format!(
        "Removing the saved PIN affects {affected} linked identity/identities; the token record, links and any legacy credential are preserved. Type YES to confirm: "
    ))?;
    if confirm.trim() != "YES" {
        return note(prompt, "Not confirmed. The PIN was not removed.");
    }
    if vault.clear_pin(&token_id).is_err() {
        return note(prompt, "The PIN could not be removed. Nothing was changed.");
    }
    save_vault(
        &mut vault,
        prompt,
        "Saved PIN removed. The token record and its links are unchanged.",
    )
}

fn delete_identity<F>(directory: &Path, prompt: &mut F) -> Result<(), CatalogError>
where
    F: FnMut(&str) -> Result<String, CatalogError>,
{
    let Some(entry) = pick_identity(directory, prompt, "delete")? else {
        return Ok(());
    };
    let confirm = prompt(
        "Deleting removes this identity, its private fields and its token links. Shared token records, their saved PINs and any legacy credential are preserved. Type YES to confirm: ",
    )?;
    if confirm.trim() != "YES" {
        return note(prompt, "Not confirmed. Nothing was deleted.");
    }
    // Catalog removal first: if it fails, nothing private was destroyed.
    // The reverse order could strand a catalog entry whose fields and
    // links were already deleted — strictly worse for the user's own data.
    match identity::remove(directory, &entry.id) {
        Ok(()) => {}
        Err(CatalogError::Busy) => {
            return note(
                prompt,
                "The identity catalog is busy. Nothing was deleted; try again.",
            );
        }
        Err(error) => return Err(error),
    }
    let Some(mut vault) = open_vault(directory, prompt)? else {
        return Ok(());
    };
    vault.remove_identity(&entry.id);
    save_vault(
        &mut vault,
        prompt,
        "Identity deleted. Shared token records and their credentials are unchanged.",
    )
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::run_with_prompt;
    use crate::identity::{self, CatalogError};

    fn fixture(name: &str) -> PathBuf {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "signet-identity-ui-test-{}-{name}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    fn run_script(directory: &Path, script: &[&str]) -> Result<(), CatalogError> {
        let mut answers = script.iter();
        let mut prompt = |_: &str| {
            answers
                .next()
                .map(|answer| (*answer).to_string())
                .ok_or(CatalogError::ConsoleUnavailable)
        };
        run_with_prompt(directory, &mut prompt)
    }

    #[test]
    fn scripted_setup_creates_two_uniquely_named_identities() {
        let directory = fixture("create");
        run_script(
            &directory,
            &["", "n", "Personal", "", "n", "Business", "", "q"],
        )
        .unwrap();
        let entries = identity::list(&directory).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "Personal");
        assert_eq!(entries[1].name, "Business");
        assert_ne!(entries[0].id, entries[1].id);
    }

    #[test]
    fn scripted_field_enrollment_preserves_leading_zeroes_without_exposure() {
        let directory = fixture("fields");
        run_script(&directory, &["", "n", "Personal", "", "q"]).unwrap();
        // Enroll a synthetic value with leading zeroes through the hidden
        // prompt seam — argv/environment/history never carry it.
        run_script(&directory, &["", "f", "1", "cnp", "0012345678901", "", "q"]).unwrap();
        let vault = crate::vault::load(&directory).unwrap();
        let entry = identity::list(&directory).unwrap().remove(0);
        assert_eq!(
            vault.field_value(&entry.id, "cnp").as_deref(),
            Some("0012345678901"),
            "leading zeroes must survive byte-for-byte"
        );
        // The vault file contains neither value nor key in plaintext.
        let raw = std::fs::read(directory.join("identity-vault.bin")).unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(!text.contains("0012345678901"));
        assert!(!text.contains("cnp"));
        // The public catalog carries no field material at all.
        let catalog = std::fs::read_to_string(directory.join("identity-catalog.json")).unwrap();
        assert!(!catalog.contains("0012345678901"));
        assert!(!catalog.contains("cnp"));
    }

    #[test]
    fn corrupted_vault_is_reported_without_overwrite_or_plaintext_fallback() {
        let directory = fixture("corrupt");
        run_script(&directory, &["", "n", "Personal", "", "q"]).unwrap();
        run_script(&directory, &["", "f", "1", "cnp", "0012345678901", "", "q"]).unwrap();
        let path = directory.join("identity-vault.bin");
        let mut raw = std::fs::read(&path).unwrap();
        let len = raw.len();
        raw[len - 1] ^= 0xFF;
        std::fs::write(&path, &raw).unwrap();
        // The UI reports corruption and changes nothing; the file survives.
        run_script(&directory, &["", "f", "1", "other", "999", "", "q"]).unwrap();
        assert_eq!(
            std::fs::read(&path).unwrap(),
            raw,
            "corrupt vault overwritten"
        );
        assert!(matches!(
            crate::vault::load(&directory),
            Err(crate::vault::VaultError::Corrupt)
        ));
    }

    #[test]
    fn empty_or_invalid_field_input_saves_nothing() {
        let directory = fixture("empty");
        run_script(&directory, &["", "n", "Personal", "", "q"]).unwrap();
        // Empty value cancels.
        run_script(&directory, &["", "f", "1", "cnp", "", "", "q"]).unwrap();
        assert!(crate::vault::load(&directory).unwrap().is_absent());
        // Invalid key characters reject without saving.
        run_script(&directory, &["", "f", "1", "bad key!", "123", "", "q"]).unwrap();
        assert!(crate::vault::load(&directory).unwrap().is_absent());
    }

    #[test]
    fn scripted_rename_preserves_id_and_duplicate_name_is_not_saved() {
        let directory = fixture("rename");
        run_script(&directory, &["", "n", "Personal", "", "q"]).unwrap();
        let original = identity::list(&directory).unwrap()[0].clone();
        run_script(&directory, &["", "n", "PERSONAL", "", "q"]).unwrap();
        assert_eq!(identity::list(&directory).unwrap().len(), 1);
        run_script(&directory, &["", "r", "1", "Business", "", "q"]).unwrap();
        let entries = identity::list(&directory).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, original.id);
        assert_eq!(entries[0].name, "Business");
    }

    fn token_fixture(directory: &Path, label: &str, serial: &str, seed: u8) -> (PathBuf, String) {
        use sha2::{Digest, Sha256};
        let der = format!("3082{:02x}{:02x}0500", seed, seed.wrapping_add(1));
        let der_bytes: Vec<u8> = (0..der.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&der[index..index + 2], 16).unwrap())
            .collect();
        let fingerprint = format!("{:x}", Sha256::digest(&der_bytes));
        let fixture = serde_json::json!({
            "schema_version": "1.0",
            "tokens": [{
                "label": label,
                "manufacturer": "Synthetic Manufacturer",
                "model": "Synthetic Model",
                "serial": serial,
                "certificate_access": "public",
                "certificates": [{
                    "type": "x509-signing",
                    "der_hex": der,
                    "issuer": "Synthetic CA",
                    "not_before": "2026-01-01T00:00:00Z",
                    "not_after": "2027-01-01T00:00:00Z",
                    "key_usage": ["digital-signature"],
                    "extended_usage": [],
                    "key_id": "key-1",
                }],
                "key_ids": ["key-1"],
            }],
        });
        let path = directory.join(format!("tokens-{label}.json"));
        std::fs::write(&path, fixture.to_string()).unwrap();
        (path, fingerprint)
    }

    #[test]
    fn scripted_link_then_unlink_preserves_pin_and_records() {
        let directory = fixture("linkflow");
        run_script(&directory, &["", "n", "Personal", "", "q"]).unwrap();
        let (fixture_path, fingerprint) = token_fixture(&directory, "TokenA", "001", 7);
        let fixture_text = fixture_path.to_string_lossy().to_string();
        // Link: identity 1, fixture path, fingerprint, no selector.
        run_script(
            &directory,
            &["", "l", "1", &fixture_text, &fingerprint, "", "", "q"],
        )
        .unwrap();
        let entry = identity::list(&directory).unwrap().remove(0);
        let vault = crate::vault::load(&directory).unwrap();
        let links = vault.linked_tokens(&entry.id);
        assert_eq!(links.len(), 1);
        let token = links[0].clone();
        // Save a PIN with correct opt-in.
        run_script(&directory, &["", "p", "1", "YES", "0000", "", "q"]).unwrap();
        assert_eq!(
            crate::vault::load(&directory)
                .unwrap()
                .pin_value(&token)
                .as_deref(),
            Some("0000")
        );
        // Unlink with typed confirmation: only the association goes away.
        run_script(&directory, &["", "u", "1", "1", "YES", "", "q"]).unwrap();
        let vault = crate::vault::load(&directory).unwrap();
        assert!(vault.linked_tokens(&entry.id).is_empty());
        assert!(vault.token_exists(&token));
        assert_eq!(vault.pin_value(&token).as_deref(), Some("0000"));
    }

    #[test]
    fn yes_gates_reject_lowercase_and_empty_confirmations() {
        let directory = fixture("gates");
        run_script(&directory, &["", "n", "Personal", "", "q"]).unwrap();
        let (fixture_path, fingerprint) = token_fixture(&directory, "TokenB", "002", 9);
        let fixture_text = fixture_path.to_string_lossy().to_string();
        run_script(
            &directory,
            &["", "l", "1", &fixture_text, &fingerprint, "", "", "q"],
        )
        .unwrap();
        let entry = identity::list(&directory).unwrap().remove(0);
        let token = crate::vault::load(&directory)
            .unwrap()
            .linked_tokens(&entry.id)[0]
            .clone();
        // Lowercase yes must not store a PIN.
        // A non-empty PIN follows the lowercase yes: if the YES gate were
        // removed or weakened, the flow would reach the PIN prompt and store
        // it — failing the assertion below. An empty answer here could not
        // distinguish rejection from an empty-PIN cancel.
        run_script(&directory, &["", "p", "1", "yes", "1234", "q"]).unwrap();
        assert!(
            crate::vault::load(&directory)
                .unwrap()
                .pin_value(&token)
                .is_none()
        );
        // Correct opt-in, then lowercase-gated unlink must keep the link.
        run_script(&directory, &["", "p", "1", "YES", "0000", "", "q"]).unwrap();
        run_script(&directory, &["", "u", "1", "1", "yes", "", "q"]).unwrap();
        assert_eq!(
            crate::vault::load(&directory)
                .unwrap()
                .linked_tokens(&entry.id)
                .len(),
            1
        );
        // Delete with empty confirmation must keep everything.
        run_script(&directory, &["", "d", "1", "", "", "q"]).unwrap();
        assert_eq!(identity::list(&directory).unwrap().len(), 1);
        // Confirmed delete: identity gone, token record and PIN survive.
        run_script(&directory, &["", "d", "1", "YES", "", "q"]).unwrap();
        assert!(identity::list(&directory).unwrap().is_empty());
        let vault = crate::vault::load(&directory).unwrap();
        assert!(vault.token_exists(&token));
        assert_eq!(vault.pin_value(&token).as_deref(), Some("0000"));
        assert!(vault.linked_tokens(&entry.id).is_empty());
    }

    #[test]
    fn failed_selection_creates_no_token_record() {
        let directory = fixture("badsel");
        run_script(&directory, &["", "n", "Personal", "", "q"]).unwrap();
        let (fixture_path, _) = token_fixture(&directory, "TokenC", "003", 11);
        let fixture_text = fixture_path.to_string_lossy().to_string();
        let wrong_fp = "0".repeat(64);
        run_script(
            &directory,
            &["", "l", "1", &fixture_text, &wrong_fp, "", "", "q"],
        )
        .unwrap();
        assert!(
            crate::vault::load(&directory)
                .unwrap()
                .token_ids()
                .is_empty()
        );
    }
}
