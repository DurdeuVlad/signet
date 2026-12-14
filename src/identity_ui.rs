use std::{fmt::Write, io::IsTerminal, path::Path};

use crate::identity::{self, CatalogError};

const INTRO: &str = "Signet private identity setup.\r\nDisplay names are visible to agents. Use non-sensitive labels.\r\nStop if the screen is being shared or recorded; Signet does not detect that.\r\nInput is hidden. Press Enter to continue.";
const MENU: &str = "Choose: n=new identity, r=rename identity, f=set private field, q=finish: ";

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
        "Select an identity number for the private field (hidden; empty cancels):
",
    );
    for (index, entry) in entries.iter().enumerate() {
        write!(
            menu,
            "{}. {}
",
            index + 1,
            entry.name
        )
        .expect("writing to a string");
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
}
