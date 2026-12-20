//! pax-only options live beside the selected pacman configuration.
use std::fs;
use std::io::ErrorKind;
use std::ops::Range;
use std::path::{Path, PathBuf};

use crate::error::{PaxError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AurSource {
    Aur,
    Vaur,
}

impl AurSource {
    pub const ALL: [Self; 2] = [Self::Aur, Self::Vaur];

    pub fn name(self) -> &'static str {
        match self {
            Self::Aur => "aur",
            Self::Vaur => "vaur",
        }
    }

    pub fn base_url(self) -> &'static str {
        match self {
            Self::Aur => "https://aur.archlinux.org",
            Self::Vaur => "https://vaur.butterfly.so",
        }
    }
}

impl std::fmt::Display for AurSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Aur => "AUR",
            Self::Vaur => "VAUR",
        })
    }
}

pub fn path_for(pacman_conf: &Path) -> PathBuf {
    pacman_conf.with_file_name("pax.conf")
}

pub fn aur_source(pacman_conf: &Path) -> Result<Option<AurSource>> {
    let path = path_for(pacman_conf);
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Some(AurSource::Aur)),
        Err(e) => return Err(e.into()),
        Ok(_) => (),
    }
    // A broken symlink or unreadable file is not an absent setting.
    let text = fs::read_to_string(&path)?;
    Ok(aur_value(&path, &text)?.0)
}

// Record only the value span so comments, spacing and line endings survive edits.
fn aur_value(path: &Path, text: &str) -> Result<(Option<AurSource>, Option<Range<usize>>)> {
    let mut source = Some(AurSource::Aur);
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
        source = match value {
            "true" => Some(AurSource::Aur),
            "vaur" => Some(AurSource::Vaur),
            "false" => None,
            _ => return Err(invalid("expected AUR = true, false or vaur")),
        };
        let end = start + line.len();
        found = Some(end - value.len()..end);
    }
    Ok((source, found))
}

pub fn set_aur(
    path: &Path,
    text: &str,
    source: AurSource,
    enabled: bool,
) -> Result<Option<String>> {
    let (current, range) = aur_value(path, text)?;
    if (current == Some(source)) == enabled {
        return Ok(None);
    }
    let value = match (enabled, source) {
        (false, _) => "false",
        (true, AurSource::Aur) => "true",
        (true, AurSource::Vaur) => "vaur",
    };
    let mut updated = text.to_owned();
    match range {
        Some(range) => updated.replace_range(range, value),
        None => {
            let nl = if text.contains("\r\n") { "\r\n" } else { "\n" };
            if !text.is_empty() && !text.ends_with('\n') {
                updated.push_str(nl);
            }
            updated.push_str("AUR = ");
            updated.push_str(value);
            updated.push_str(nl);
        }
    }
    Ok(Some(updated))
}

#[cfg(test)]
mod tests {
    use super::*;
    use AurSource::{Aur, Vaur};

    #[test]
    fn toggle_preserves_comments_and_only_replaces_the_active_value() {
        let path = Path::new("pax.conf");
        let text = "# AUR = true\r\n  AUR\t= false   # local choice\r\n";
        let on = set_aur(path, text, Aur, true).unwrap().unwrap();
        assert_eq!(on, "# AUR = true\r\n  AUR\t= true   # local choice\r\n");
        assert_eq!(set_aur(path, &on, Aur, false).unwrap().unwrap(), text);
        assert!(set_aur(path, text, Aur, false).unwrap().is_none());
        assert!(set_aur(path, "", Aur, true).unwrap().is_none());
        assert_eq!(
            set_aur(path, "# note", Aur, false).unwrap().unwrap(),
            "# note\nAUR = false\n"
        );
    }

    #[test]
    fn selecting_one_source_replaces_the_other_and_never_falls_back() {
        let path = Path::new("pax.conf");
        for initial in ["", "AUR = true\n", "AUR = false\n"] {
            let vaur = set_aur(path, initial, Vaur, true).unwrap().unwrap();
            assert_eq!(aur_value(path, &vaur).unwrap().0, Some(Vaur));
            assert!(set_aur(path, &vaur, Aur, false).unwrap().is_none());
            assert!(set_aur(path, &vaur, Vaur, true).unwrap().is_none());
            let off = set_aur(path, &vaur, Vaur, false).unwrap().unwrap();
            assert_eq!(aur_value(path, &off).unwrap().0, None);
            let back = set_aur(path, &vaur, Aur, true).unwrap().unwrap();
            assert_eq!(aur_value(path, &back).unwrap().0, Some(Aur));
            assert!(set_aur(path, &back, Vaur, false).unwrap().is_none());
        }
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
            assert!(set_aur(Path::new("pax.conf"), text, Aur, true).is_err());
        }
    }
}
