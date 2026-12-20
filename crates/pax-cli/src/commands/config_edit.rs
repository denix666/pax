use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use tempfile::NamedTempFile;

/// Only pax.conf may be created. Never replace the selected pacman.conf via an alias.
pub(super) fn update_settings(
    pacman_conf: &Path,
    path: &Path,
    edit: impl FnOnce(&str) -> Result<Option<String>>,
) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => {
            let pacman = fs::metadata(pacman_conf)?;
            let settings = fs::metadata(path)?;
            ensure!(
                (pacman.dev(), pacman.ino()) != (settings.dev(), settings.ino()),
                "pax.conf and pacman.conf must be different files"
            );
            return update(path, edit);
        }
        Err(e) if e.kind() == ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    let Some(text) = edit("")? else {
        return Ok(false);
    };
    let target = std::path::absolute(path)?;
    let parent = target.parent().context("missing settings directory")?;
    let directory = File::open(parent)?;
    let mut file = NamedTempFile::new_in(parent)?;
    file.write_all(text.as_bytes())?;
    // Unprivileged searches and shell completion must see the same policy.
    file.as_file()
        .set_permissions(fs::Permissions::from_mode(0o644))?;
    file.as_file().sync_all()?;
    file.persist_noclobber(&target)?;
    directory
        .sync_all()
        .context("pax.conf created, but failed to sync its directory")?;
    Ok(true)
}

/// The caller holds db.lck and validates the candidate before returning it.
/// Replace the symlink target, preserving the requested path for Includes.
pub(super) fn update(
    config_path: &Path,
    edit: impl FnOnce(&str) -> Result<Option<String>>,
) -> Result<bool> {
    let target = fs::canonicalize(config_path)
        .with_context(|| format!("failed to resolve {}", config_path.display()))?;
    let mut original =
        File::open(&target).with_context(|| format!("failed to open {}", target.display()))?;
    let metadata = original.metadata()?;
    ensure!(
        metadata.is_file(),
        "{} is not a regular file",
        target.display()
    );
    let mut content = String::new();
    original
        .read_to_string(&mut content)
        .with_context(|| format!("failed to read {}", target.display()))?;
    let Some(updated) =
        edit(&content).with_context(|| format!("failed to edit {}", config_path.display()))?
    else {
        return Ok(false);
    };
    let parent = target
        .parent()
        .context("configuration has no parent directory")?;
    let directory = File::open(parent).with_context(|| {
        format!(
            "failed to open configuration directory {}",
            parent.display()
        )
    })?;
    let mut temporary = NamedTempFile::new_in(parent)
        .with_context(|| format!("failed to create temporary file in {}", parent.display()))?;
    temporary
        .write_all(updated.as_bytes())
        .with_context(|| format!("failed to stage {}", target.display()))?;

    let temporary_metadata = temporary.as_file().metadata()?;
    if temporary_metadata.uid() != metadata.uid() || temporary_metadata.gid() != metadata.gid() {
        // SAFETY: the file descriptor is live and uid/gid come from file metadata.
        let result = unsafe {
            libc::fchown(
                temporary.as_file().as_raw_fd(),
                metadata.uid(),
                metadata.gid(),
            )
        };
        if result != 0 {
            return Err(std::io::Error::last_os_error())
                .context("failed to preserve configuration ownership");
        }
    }
    // chown may clear set-ID bits, so restore permissions afterwards.
    temporary
        .as_file()
        .set_permissions(metadata.permissions())?;
    temporary.as_file().sync_all()?;
    let current = fs::metadata(config_path)?;
    ensure!(
        fs::canonicalize(config_path)? == target
            && current.dev() == metadata.dev()
            && current.ino() == metadata.ino()
            && current.ctime() == metadata.ctime()
            && current.ctime_nsec() == metadata.ctime_nsec()
            && fs::read(&target)? == content.as_bytes(),
        "configuration changed while editing {}",
        config_path.display()
    );
    temporary
        .persist(&target)
        .with_context(|| format!("failed to replace {}", target.display()))?;
    directory
        .sync_all()
        .context("configuration updated, but failed to sync its directory")?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_are_optional_and_do_not_follow_aliases_to_pacman_conf() {
        use pax_core::settings;
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("pacman.conf");
        fs::write(&config, "[options]\n").unwrap();
        let path = settings::path_for(&config);
        let change = |enabled| {
            update_settings(&config, &path, |text| {
                Ok(settings::set_aur(
                    &path,
                    text,
                    settings::AurSource::Aur,
                    enabled,
                )?)
            })
        };
        assert_eq!(
            settings::aur_source(&config).unwrap(),
            Some(settings::AurSource::Aur)
        );
        assert!(!change(true).unwrap());
        assert!(!path.exists());
        assert!(change(false).unwrap());
        assert_eq!(settings::aur_source(&config).unwrap(), None);
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o644);
        assert!(change(true).unwrap());
        assert_eq!(
            settings::aur_source(&config).unwrap(),
            Some(settings::AurSource::Aur)
        );
        let alias = dir.path().join("alias");
        symlink(&config, &alias).unwrap();
        assert!(update_settings(&config, &alias, |_| Ok(Some("oops".into()))).is_err());
        assert_eq!(fs::read_to_string(&config).unwrap(), "[options]\n");
    }

    #[test]
    fn concurrent_edit_is_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pacman.conf");
        fs::write(&path, "[options]\n").unwrap();
        let result = update(&path, |text| {
            fs::write(&path, "[options]\nColor\n")?;
            Ok(Some(format!("{text}[extra]\nServer = https://mirror\n")))
        });
        assert!(result.is_err());
        assert_eq!(fs::read_to_string(path).unwrap(), "[options]\nColor\n");
    }
}
