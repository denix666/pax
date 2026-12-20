use std::collections::HashSet;

use anyhow::Result;
use owo_colors::OwoColorize;
use pax_alpm::db::DatabaseHandle;
use pax_aur::{aur_info, group_aur_targets, resolve_aur_targets};

use pax_core::settings::AurSource;
use pax_core::version::Version;

use super::confirm;

pub fn run(
    db: &mut DatabaseHandle,
    source: AurSource,
    skip_review: bool,
    noconfirm: bool,
    allow_root: bool,
) -> Result<()> {
    super::aur::check_root(allow_root);

    db.ensure_both()?;

    println!(":: Checking for {source} updates...");

    let sync_names: HashSet<String> = db
        .sync_packages_with_repo_index()?
        .iter()
        .map(|(p, _)| p.info.name.clone())
        .collect();

    let installed_names: HashSet<String> = db
        .installed_packages()?
        .iter()
        .map(|p| p.info.name.clone())
        .collect();

    let ignore_pkgs = db.config.ignore_pkgs.clone();
    let ignore_groups = db.config.ignore_groups.clone();
    let foreign: Vec<_> = db
        .installed_packages()?
        .into_iter()
        .filter(|p| !sync_names.contains(&p.info.name))
        .collect();

    if foreign.is_empty() {
        println!("No foreign packages found.");
        return Ok(());
    }

    let names: Vec<&str> = foreign.iter().map(|p| p.info.name.as_str()).collect();

    let aur_pkgs = aur_info(source, &names)?;

    let mut upgrade_names: Vec<String> = Vec::new();

    for aur_pkg in &aur_pkgs {
        let Some(local) = foreign.iter().find(|p| p.info.name == aur_pkg.name) else {
            continue;
        };

        let Ok(new_ver) = Version::parse(&aur_pkg.version) else {
            continue;
        };

        if new_ver > local.info.version {
            if is_ignored(
                &ignore_pkgs,
                &ignore_groups,
                &local.info.name,
                &local.info.groups,
            ) {
                eprintln!(
                    "warning: {}: ignoring {source} upgrade ({} -> {}; IgnorePkg/IgnoreGroup)",
                    local.info.name, local.info.version, new_ver
                );
                continue;
            }
            upgrade_names.push(aur_pkg.name.clone());
        }
    }

    if upgrade_names.is_empty() {
        println!("No {source} updates to apply.");
        return Ok(());
    }

    println!(":: Resolving {source} dependencies...");
    let upgrade_refs: Vec<&str> = upgrade_names.iter().map(|s| s.as_str()).collect();
    let aur_targets = resolve_aur_targets(source, &upgrade_refs, &installed_names, &sync_names)
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    if aur_targets.is_empty() {
        println!("All {source} packages are up to date.");
        return Ok(());
    }

    // An ignored, uninstalled package may have been discovered as a new dependency.
    // Reject the plan rather than silently dropping a required dependency or installing it.
    for target in &aur_targets {
        if ignore_pkgs.contains(&target.package.name) {
            anyhow::bail!(
                "required {source} dependency {} is ignored by IgnorePkg",
                target.package.name
            );
        }
    }

    let groups = group_aur_targets(&aur_targets).map_err(|error| anyhow::anyhow!("{error}"))?;

    let mut all_repo_deps: Vec<String> = Vec::new();
    for target in &aur_targets {
        all_repo_deps.extend(target.repo_depends.iter().cloned());
        all_repo_deps.extend(target.make_depends.iter().cloned());
    }
    all_repo_deps.sort();
    all_repo_deps.dedup();

    println!("\n{}", format!("{source} packages to upgrade:").bold());
    for target in &aur_targets {
        let local_ver = foreign
            .iter()
            .find(|p| p.info.name == target.package.name)
            .map(|p| p.info.version.to_string());
        if let Some(old) = local_ver {
            println!(
                "  {}/{} {} -> {}",
                source.name().magenta(),
                target.package.name.bold(),
                old.red(),
                target.package.version.green(),
            );
        } else {
            println!(
                "  {}/{} {} {}",
                source.name().magenta(),
                target.package.name.bold(),
                target.package.version.green(),
                "(new dependency)".dimmed(),
            );
        }
    }

    if !all_repo_deps.is_empty() {
        println!("\n{}", "Repo dependencies to install:".bold());
        for dep in &all_repo_deps {
            println!("  {dep}");
        }
    }

    println!("\nTotal packages: {}", aur_targets.len().to_string().bold());

    if !noconfirm && !confirm("\nProceed? [Y/n]")? {
        println!("Cancelled.");
        return Ok(());
    }

    if !all_repo_deps.is_empty() {
        println!("\n:: Installing repo dependencies...");
        super::aur::install_repo_deps(db, &all_repo_deps)?;
    }

    super::aur::build_and_install(db, source, &groups, skip_review, noconfirm, allow_root)?;

    println!(
        "\n{} {source} package(s) upgraded successfully.",
        aur_targets.len()
    );

    Ok(())
}

fn is_ignored(
    ignore_pkgs: &[String],
    ignore_groups: &[String],
    name: &str,
    groups: &[String],
) -> bool {
    ignore_pkgs.iter().any(|ignored| ignored == name)
        || groups.iter().any(|group| ignore_groups.contains(group))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignores_configured_packages_without_ignoring_other_split_outputs() {
        let ignore_pkgs = vec!["dbeaver".into(), "flameshot".into(), "datacraft-bin".into()];
        for name in ["dbeaver", "flameshot", "datacraft-bin"] {
            assert!(is_ignored(&ignore_pkgs, &[], name, &[]));
        }
        for name in ["barrier", "barrier-headless", "flameshot-git", "datacraft"] {
            assert!(!is_ignored(&ignore_pkgs, &[], name, &[]));
        }
    }

    #[test]
    fn respects_installed_package_groups() {
        let ignore_groups = vec!["held-apps".into()];
        assert!(is_ignored(
            &[],
            &ignore_groups,
            "app",
            &["other".into(), "held-apps".into()]
        ));
        assert!(!is_ignored(&[], &ignore_groups, "app", &["other".into()]));
        assert!(!is_ignored(&[], &ignore_groups, "held-apps", &[]));
    }
}
