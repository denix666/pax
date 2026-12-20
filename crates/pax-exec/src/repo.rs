use std::path::Path;

use pax_core::config::PacmanConfig;
use pax_core::error::{PaxError::Repository, Result};

#[derive(Clone, Copy)]
pub enum Edit<'a> {
    Add(&'a str),
    Enable,
    Disable,
    Remove,
}

fn valid_name(name: &str) -> bool {
    !matches!(name, "" | "options" | "local")
        && !name.starts_with(['.', '-'])
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.+@".contains(&b))
}

fn validate_server(url: &str) -> Result<()> {
    let invalid = || {
        Repository("expected an HTTP(S) server URL without credentials, query or fragment".into())
    };
    let uri: ureq::http::Uri = url.parse().map_err(|_| invalid())?;
    if !matches!(uri.scheme_str(), Some("http" | "https"))
        || uri.host().is_none_or(str::is_empty)
        || uri.authority().is_some_and(|a| a.as_str().contains('@'))
        || uri.query().is_some()
        || url.contains(['#', '\\'])
        || url.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(invalid());
    }
    Ok(())
}

// Keep the original lines: the effective configuration has already expanded
// Includes and substitutions, and cannot be serialized back losslessly.
fn header(line: &str) -> Option<(&str, bool)> {
    let line = line.trim_start();
    let uncommented = line.strip_prefix('#');
    let text = uncommented.unwrap_or(line).split('#').next()?.trim();
    let name = text.strip_prefix('[')?.strip_suffix(']')?;
    Some((name, uncommented.is_none()))
}

pub fn disabled_names(content: &str) -> impl Iterator<Item = &str> {
    content.lines().filter_map(|line| match header(line) {
        Some((name, false)) if valid_name(name) => Some(name),
        _ => None,
    })
}

fn is_directive(line: &str) -> bool {
    let text = line.trim_start_matches(|c: char| c == '#' || c.is_whitespace());
    text.split_once('=').is_some_and(|(key, _)| {
        matches!(
            key.trim(),
            "Server" | "CacheServer" | "Include" | "SigLevel" | "Usage"
        )
    })
}

fn rewrite(content: &str, name: &str, enabled: bool, remove: bool) -> Result<String> {
    let mut output = String::with_capacity(content.len());
    let mut inside = false;
    let mut past_commented_header = false;
    for line in content.split_inclusive('\n') {
        let section = header(line);
        if let Some((key, active)) = section {
            // A commented header ends the editable block, but pacman still
            // assigns any following active directives to the previous section.
            past_commented_header = !active && (inside || past_commented_header);
            inside = key == name;
        } else if past_commented_header
            && !line.trim().is_empty()
            && !line.trim_start().starts_with('#')
        {
            return Err(Repository(format!(
                "ambiguous section boundary after [{name}]; edit manually"
            )));
        }
        if !inside || line.trim().is_empty() {
            output.push_str(line);
            continue;
        }
        if section.is_none() {
            let directive = is_directive(line);
            if !line.trim_start().starts_with('#') && (!enabled || !directive) {
                return Err(Repository(format!(
                    "ambiguous directive in [{name}]; edit manually"
                )));
            }
            if !directive {
                output.push_str(line);
                continue;
            }
        }
        if remove {
            continue;
        }
        if enabled {
            // Double-comment inactive directives so enabling never revives
            // an old mirror or a deliberately commented-out SigLevel.
            output.push('#');
            output.push_str(line);
        } else {
            output.push_str(&line.replacen('#', "", 1));
        }
    }
    Ok(output)
}

/// Return a verified main-file replacement, or None for an idempotent toggle.
pub fn edit(path: &Path, content: &str, name: &str, action: Edit<'_>) -> Result<Option<String>> {
    if !valid_name(name) {
        return Err(Repository(format!("invalid or reserved name: {name:?}")));
    }
    let mut before = PacmanConfig::parse(content, path)?;
    let active = before.repos.iter().filter(|repo| repo.name == name).count();
    let disabled = disabled_names(content).filter(|&key| key == name).count();
    let updated = match action {
        Edit::Add(url) => {
            if active + disabled != 0 {
                return Err(Repository(format!("[{name}] already exists")));
            }
            validate_server(url)?;
            let nl = if content.contains("\r\n") {
                "\r\n"
            } else {
                "\n"
            };
            let mut text = content.to_owned();
            if !content.is_empty() && !content.ends_with('\n') {
                text.push_str(nl);
            }
            text.push_str(&format!("[{name}]{nl}Server = {url}{nl}"));
            text
        }
        _ => {
            match active + disabled {
                0 => return Err(Repository(format!("[{name}] not found"))),
                1 => (),
                _ => return Err(Repository(format!("multiple sections for [{name}]"))),
            }
            if active == 1
                && !content
                    .lines()
                    .any(|line| header(line) == Some((name, true)))
            {
                return Err(Repository(format!(
                    "[{name}] is defined in an included file; edit it directly"
                )));
            }
            if matches!((action, active), (Edit::Enable, 1) | (Edit::Disable, 0)) {
                return Ok(None);
            }
            rewrite(content, name, active == 1, matches!(action, Edit::Remove))?
        }
    };

    // An Include can introduce further sections or change which repository
    // owns the next directive. Reject any change outside the requested repo.
    let mut after = PacmanConfig::parse(&updated, path)?;
    let enabling = matches!(action, Edit::Add(_) | Edit::Enable);
    let mut selected = after.repos.iter().filter(|repo| repo.name == name);
    if enabling {
        let repo = selected
            .next()
            .ok_or_else(|| Repository(format!("[{name}] was not enabled")))?;
        if repo.servers.iter().all(String::is_empty) {
            return Err(Repository(format!("[{name}] has no server")));
        }
    }
    if selected.next().is_some() {
        return Err(Repository(format!(
            "unexpected [{name}] section after edit"
        )));
    }
    before.repos.retain(|repo| repo.name != name);
    after.repos.retain(|repo| repo.name != name);
    if before != after {
        return Err(Repository(format!(
            "editing [{name}] would affect other sections; edit manually"
        )));
    }
    Ok(Some(updated))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pax_core::config::SigLevel;
    use std::fs;

    #[test]
    fn toggle_preserves_priority_comments_and_signature_policy() {
        let path = Path::new("pacman.conf");
        let original = "[options]\r\nSigLevel = Required\r\n[core]\r\nServer = https://one\r\n  [extra] # priority\r\n# note\r\n# SigLevel = Never\r\n  Server = https://two/$repo\r\n#Server = https://old\r\nServer = https://three\r\n#[testing]\r\n#Server = https://four\r\n[last]\r\nServer = https://five";
        let off = edit(path, original, "extra", Edit::Disable)
            .unwrap()
            .unwrap();
        let cfg = PacmanConfig::parse(&off, path).unwrap();
        assert_eq!(
            cfg.repos
                .iter()
                .map(|r| r.name.as_str())
                .collect::<Vec<_>>(),
            ["core", "last"]
        );
        assert_eq!(
            disabled_names(&off).collect::<Vec<_>>(),
            ["extra", "testing"]
        );
        assert!(edit(path, &off, "extra", Edit::Disable).unwrap().is_none());
        let on = edit(path, &off, "extra", Edit::Enable).unwrap().unwrap();
        assert_eq!(on, original);
        assert!(edit(path, &on, "extra", Edit::Enable).unwrap().is_none());
    }

    #[test]
    fn manual_comments_and_relative_mirrors_work_without_editing_includes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pacman.conf");
        let mirrors = dir.path().join("mirrors");
        fs::write(&mirrors, "Server = https://mirror/$repo/$arch\n").unwrap();
        let text = "[options]\nArchitecture = x86_64\n# [multilib]\n# SigLevel = Required\n# Include = mirrors\n# keep\n[core]\nInclude = mirrors\n";
        let on = edit(&path, text, "multilib", Edit::Enable)
            .unwrap()
            .unwrap();
        let cfg = PacmanConfig::parse(&on, &path).unwrap();
        assert_eq!(cfg.repos[0].servers, ["https://mirror/multilib/x86_64"]);
        assert_eq!(cfg.repos[0].sig_level.unwrap().package, SigLevel::Required);
        for source in [text, &on] {
            let removed = edit(&path, source, "multilib", Edit::Remove)
                .unwrap()
                .unwrap();
            assert_eq!(
                removed,
                "[options]\nArchitecture = x86_64\n# keep\n[core]\nInclude = mirrors\n"
            );
        }
        assert_eq!(
            fs::read_to_string(mirrors).unwrap(),
            "Server = https://mirror/$repo/$arch\n"
        );
    }

    #[test]
    fn included_sections_and_ambiguous_edits_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pacman.conf");
        fs::write(
            dir.path().join("repos"),
            "[extra]\nServer = https://other\n",
        )
        .unwrap();
        let text = "[core]\nServer = https://one\nInclude = repos\n";
        for name in ["core", "extra"] {
            for action in [Edit::Disable, Edit::Remove, Edit::Add("https://new")] {
                assert!(edit(&path, text, name, action).is_err());
            }
        }
        for text in [
            "#[core]\n#Include = missing",
            "#[core]\nServer = https://one",
            "#[core]\n#Server = https://one\n#[extra]\nServer = https://two",
            "[core]\n#[core]",
            "#[core]\n#SigLevel = Required",
            "[options]\n",
        ] {
            assert!(edit(&path, text, "core", Edit::Enable).is_err());
        }
    }

    #[test]
    fn add_inherits_policy_and_rejects_injection_and_duplicates() {
        let path = Path::new("pacman.conf");
        let text = "[options]\r\nSigLevel = Required\r\nArchitecture = x86_64";
        let add = Edit::Add("https://example.org/$repo/$arch");
        let new = edit(path, text, "my-repo", add).unwrap().unwrap();
        assert!(new.ends_with("\r\n[my-repo]\r\nServer = https://example.org/$repo/$arch\r\n"));
        let cfg = PacmanConfig::parse(&new, path).unwrap();
        assert_eq!(cfg.repos[0].servers, ["https://example.org/my-repo/x86_64"]);
        assert_eq!(
            cfg.repos[0].sig_level.unwrap_or(cfg.sig_level).package,
            SigLevel::Required
        );
        for name in ["", "options", "local", "../bad", "x]\n[bad", "my-repo"] {
            assert!(edit(path, &new, name, add).is_err());
        }
        for url in [
            "bad",
            "https://",
            "https://a\nSigLevel = Never",
            "https://a #x",
            "https://user:secret@host",
            "https://a?q=1",
        ] {
            assert!(edit(path, text, "repo", Edit::Add(url)).is_err());
        }
    }
}
