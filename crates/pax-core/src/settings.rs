//! pax-only options live beside the selected pacman configuration.
use std::fs;
use std::io::ErrorKind;
use std::ops::Range;
use std::path::{Path, PathBuf};

use crate::error::{PaxError, Result};

pub fn path_for(pacman_conf: &Path) -> PathBuf {
    pacman_conf.with_file_name("pax.conf")
}

pub fn aur_enabled(pacman_conf: &Path) -> Result<bool> {
    let path = path_for(pacman_conf);
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(true),
        Err(e) => return Err(e.into()),
        Ok(_) => (),
    }
    // A broken symlink or unreadable file is not an absent setting.
    let text = fs::read_to_string(&path)?;
    Ok(aur_value(&path, &text)?.is_none_or(|range| &text[range] == "true"))
}

// Record only the value span so comments, spacing and line endings survive edits.
fn aur_value(path: &Path, text: &str) -> Result<Option<Range<usize>>> {
    let mut found = None;
    let mut offset = 0;
    for (index, raw) in text.split_inclusive('\n').enumerate() {
        let start = offset;
        offset += raw.len();
        let line = raw.split('#').next().unwrap_or_default().trim_end();
        if line.is_empty() {
            continue;
        }
        let invalid = |message: &str| PaxError::ConfigParse {
            path: path.to_owned(),
            line: index + 1,
            message: message.into(),
        };
        let Some((key, value)) = line.split_once('=') else {
            return Err(invalid("expected a key = value setting"));
        };
        if key.trim() != "AUR" {
            return Err(invalid("unknown pax setting; expected AUR"));
        }
        if found.is_some() {
            return Err(invalid("duplicate AUR setting"));
        }
        let value = value.trim_start();
        if !matches!(value, "true" | "false") {
            return Err(invalid("expected AUR = true or AUR = false"));
        }
        let end = start + line.len();
        found = Some(end - value.len()..end);
    }
    Ok(found)
}

pub fn set_aur(path: &Path, text: &str, enabled: bool) -> Result<Option<String>> {
    let value = if enabled { "true" } else { "false" };
    let mut updated = text.to_owned();
    match aur_value(path, text)? {
        Some(range) if &text[range.clone()] == value => return Ok(None),
        Some(range) => updated.replace_range(range, value),
        None if enabled => return Ok(None),
        None => {
            let nl = if text.contains("\r\n") { "\r\n" } else { "\n" };
            if !text.is_empty() && !text.ends_with('\n') {
                updated.push_str(nl);
            }
            updated.push_str("AUR = false");
            updated.push_str(nl);
        }
    }
    Ok(Some(updated))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toggle_preserves_comments_and_only_replaces_the_active_value() {
        let path = Path::new("pax.conf");
        let text = "# AUR = true\r\n  AUR\t= false   # local choice\r\n";
        let on = set_aur(path, text, true).unwrap().unwrap();
        assert_eq!(on, "# AUR = true\r\n  AUR\t= true   # local choice\r\n");
        assert_eq!(set_aur(path, &on, false).unwrap().unwrap(), text);
        assert!(set_aur(path, text, false).unwrap().is_none());
        assert!(set_aur(path, "", true).unwrap().is_none());
        assert_eq!(
            set_aur(path, "# note", false).unwrap().unwrap(),
            "# note\nAUR = false\n"
        );
    }

    #[test]
    fn ambiguous_or_malformed_settings_are_not_rewritten() {
        for text in [
            "AUR = maybe",
            "AUR = false\nAUR = true",
            "AUR",
            "[options]\n",
            "aur = false",
        ] {
            assert!(set_aur(Path::new("pax.conf"), text, true).is_err());
        }
    }
}
