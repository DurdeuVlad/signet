use std::{fmt::Write, io::IsTerminal, path::Path};

use crate::identity::{self, CatalogError};

const INTRO: &str = "Signet private identity setup.\r\nDisplay names are visible to agents. Use non-sensitive labels.\r\nStop if the screen is being shared or recorded; Signet does not detect that.\r\nInput is hidden. Press Enter to continue.";
const MENU: &str = "Choose: n=new identity, r=rename identity, q=finish: ";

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
