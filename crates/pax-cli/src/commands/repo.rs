use std::path::Path;

use anyhow::{Context, Result};
use pax_core::config::PacmanConfig;
use pax_core::settings::{self, AurSource};
use pax_exec::repo::{self, Edit};

use crate::cli::RepoCommand;

fn print_repo(name: &str, enabled: bool) {
    // Distinguish existing binary repositories from built-in source names.
    if AurSource::ALL.iter().any(|s| s.name() == name) {
        print!("[{name}]");
    } else {
        print!("{name}");
    }
    println!("\t{}", if enabled { "enabled" } else { "disabled" });
}

pub fn run(config: &PacmanConfig, path: &Path, command: &RepoCommand) -> Result<()> {
    let (name, action, verb) = match command {
        RepoCommand::List => {
            let selected = crate::aur_source(path)?;
            let content = std::fs::read_to_string(path)
                .with_context(|| format!("failed to read {}", path.display()))?;
            for repo in &config.repos {
                print_repo(&repo.name, true);
            }
            for name in repo::disabled_names(&content) {
                print_repo(name, false);
            }
            for source in AurSource::ALL {
                let status = if selected == Some(source) {
                    "enabled"
                } else {
                    "disabled"
                };
                println!("{}\t{status}", source.name());
            }
            return Ok(());
        }
        RepoCommand::Add { name, url } => (name, Edit::Add(url), "add"),
        RepoCommand::Enable { name } => (name, Edit::Enable, "enable"),
        RepoCommand::Disable { name } => (name, Edit::Disable, "disable"),
        RepoCommand::Remove { name, .. } => (name, Edit::Remove, "remove"),
    };

    let builtin = AurSource::ALL.into_iter().find(|s| s.name() == name);
    if builtin.is_some() && matches!(action, Edit::Add(_) | Edit::Remove) {
        anyhow::bail!(
            "{name} is built in; use 'pax repo enable {name}' or 'pax repo disable {name}'"
        );
    }
    super::ensure_root();
    let _lock = pax_alpm::DbLock::acquire(&config.db_path)
        .with_context(|| format!("failed to lock {}", config.db_path.display()))?;
    let settings_path = settings::path_for(path);
    let (changed, target) = if let Some(source) = builtin {
        let enabled = matches!(action, Edit::Enable);
        let changed = super::config_edit::update_settings(path, &settings_path, |content| {
            Ok(settings::set_aur(&settings_path, content, source, enabled)?)
        })
        .with_context(|| format!("failed to {verb} {source} in {}", settings_path.display()))?;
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
        if let Some(source) = builtin {
            println!("{source} {verb}d in {}.", target.display());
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
