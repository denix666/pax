use std::path::Path;

use anyhow::{Context, Result};
use pax_core::config::PacmanConfig;
use pax_core::settings;
use pax_exec::repo::{self, Edit};

use crate::cli::RepoCommand;

fn print_repo(name: &str, enabled: bool) {
    // A literal [aur] sync database is distinct from the built-in AUR client.
    let label = if name == "aur" { "[aur]" } else { name };
    println!("{label}\t{}", if enabled { "enabled" } else { "disabled" });
}

pub fn run(config: &PacmanConfig, path: &Path, command: &RepoCommand) -> Result<()> {
    let (name, action, verb) = match command {
        RepoCommand::List => {
            let aur = crate::aur_enabled(path)?;
            let content = std::fs::read_to_string(path)
                .with_context(|| format!("failed to read {}", path.display()))?;
            for repo in &config.repos {
                print_repo(&repo.name, true);
            }
            for name in repo::disabled_names(&content) {
                print_repo(name, false);
            }
            println!("aur\t{}", if aur { "enabled" } else { "disabled" });
            return Ok(());
        }
        RepoCommand::Add { name, url } => (name, Edit::Add(url), "add"),
        RepoCommand::Enable { name } => (name, Edit::Enable, "enable"),
        RepoCommand::Disable { name } => (name, Edit::Disable, "disable"),
        RepoCommand::Remove { name, .. } => (name, Edit::Remove, "remove"),
    };

    if name == "aur" && matches!(action, Edit::Add(_) | Edit::Remove) {
        anyhow::bail!("AUR is built in; use 'pax repo enable aur' or 'pax repo disable aur'");
    }
    super::ensure_root();
    let _lock = pax_alpm::DbLock::acquire(&config.db_path)
        .with_context(|| format!("failed to lock {}", config.db_path.display()))?;
    let settings_path = settings::path_for(path);
    let (changed, target) = if name == "aur" {
        let enabled = matches!(action, Edit::Enable);
        let changed = super::config_edit::update_settings(path, &settings_path, |content| {
            Ok(settings::set_aur(&settings_path, content, enabled)?)
        })
        .with_context(|| format!("failed to {verb} AUR in {}", settings_path.display()))?;
        (changed, settings_path.as_path())
    } else {
        let changed = super::config_edit::update(path, |content| {
            let updated = repo::edit(path, content, name, action)?;
            if matches!(
                command,
                RepoCommand::Remove {
                    noconfirm: false,
                    ..
                }
            ) && !super::confirm_default_no(&format!(
                "Remove [{name}] from {}? [y/N]",
                path.display()
            ))? {
                return Ok(None);
            }
            Ok(updated)
        })?;
        (changed, path)
    };
    if changed {
        pax_exec::PaxLogger::open(&config.log_file).log_command(&[
            "repo".into(),
            verb.into(),
            name.clone(),
        ]);
        if name == "aur" {
            println!("AUR {verb}d in {}.", target.display());
        } else {
            println!("Updated [{name}] in {}.", target.display());
            if matches!(action, Edit::Enable | Edit::Add(_)) {
                println!("Run 'pax sync' with the same global options to refresh databases.");
            }
        }
    } else {
        println!("No changes to {}.", target.display());
    }
    Ok(())
}
