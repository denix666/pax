use std::collections::{HashMap, HashSet, VecDeque};

use crate::error::{AurError, Result};
use crate::rpc::{self, AurPackage};
use pax_core::settings::AurSource;

#[derive(Debug, Clone)]
pub struct AurTarget {
    pub package: AurPackage,
    pub repo_depends: Vec<String>,
    pub aur_depends: Vec<String>,
    pub make_depends: Vec<String>,
}

/// Groups only selected packages by base, with dependencies before dependents.
/// Members retain target order; ready bases are chosen by first target occurrence.
pub fn group_aur_targets(targets: &[AurTarget]) -> Result<Vec<Vec<&AurPackage>>> {
    let mut groups: Vec<Vec<&AurPackage>> = Vec::new();
    let mut base_indices = HashMap::new();
    let mut package_indices = HashMap::new();

    for target in targets {
        let package = &target.package;
        if package_indices.contains_key(package.name.as_str()) {
            continue;
        }
        let index = *base_indices
            .entry(package.package_base.as_str())
            .or_insert_with(|| {
                groups.push(Vec::new());
                groups.len() - 1
            });
        groups[index].push(package);
        package_indices.insert(package.name.as_str(), index);
    }

    let mut dependencies = vec![HashSet::new(); groups.len()];
    for (index, group) in groups.iter().enumerate() {
        for package in group {
            for dep in package.depends.iter().chain(&package.make_depends) {
                if let Some(&dependency) = package_indices.get(dep_name(dep)) {
                    if dependency != index {
                        dependencies[index].insert(dependency);
                    }
                }
            }
        }
    }

    let mut emitted = vec![false; groups.len()];
    let mut ordered = Vec::with_capacity(groups.len());
    while ordered.len() < groups.len() {
        let next = (0..groups.len())
            .find(|&index| !emitted[index] && dependencies[index].iter().all(|&dep| emitted[dep]));
        let Some(index) = next else {
            let blocked: Vec<&str> = groups
                .iter()
                .enumerate()
                .filter(|(index, _)| !emitted[*index])
                .map(|(_, group)| group[0].package_base.as_str())
                .collect();
            return Err(AurError::BuildFailed {
                pkg: blocked.join(", "),
                message: format!(
                    "cross-base dependency cycle prevents ordering selected AUR packages; blocked bases: {}",
                    blocked.join(", ")
                ),
            });
        };
        emitted[index] = true;
        ordered.push(std::mem::take(&mut groups[index]));
    }

    Ok(ordered)
}

pub fn resolve_aur_targets(
    source: AurSource,
    names: &[&str],
    installed: &HashSet<String>,
    sync_available: &HashSet<String>,
) -> Result<Vec<AurTarget>> {
    let explicit: HashSet<&str> = names.iter().copied().collect();
    let mut resolved: HashMap<String, AurPackage> = HashMap::new();
    let mut queue: VecDeque<(String, Option<String>)> = names
        .iter()
        .map(|n| (n.to_string(), None))
        .collect();
    let mut visited: HashSet<String> = HashSet::new();
    let mut required_by: HashMap<String, String> = HashMap::new();

    while !queue.is_empty() {
        let mut batch: Vec<String> = Vec::new();
        while let Some((name, by)) = queue.pop_front() {
            if visited.contains(&name)
                || (!explicit.contains(name.as_str()) && installed.contains(&name))
                || sync_available.contains(&name)
            {
                continue;
            }
            visited.insert(name.clone());
            if let Some(b) = by {
                required_by.entry(name.clone()).or_insert(b);
            }
            batch.push(name);
        }

        if batch.is_empty() {
            break;
        }

        let batch_refs: Vec<&str> = batch.iter().map(|s| s.as_str()).collect();
        let results = rpc::info(source, &batch_refs)?;

        let mut results_map: HashMap<String, AurPackage> = results
            .into_iter()
            .map(|p| (p.name.clone(), p))
            .collect();

        for name in &batch {
            let Some(pkg) = results_map.remove(name) else {
                if explicit.contains(name.as_str()) {
                    let req = required_by
                        .get(name)
                        .cloned()
                        .unwrap_or_else(|| "explicit".to_string());
                    return Err(AurError::NotFound {
                        repository: source,
                        pkg: name.clone(),
                        required_by: req,
                    });
                }
                continue;
            };

            for dep in &pkg.depends {
                let dn = dep_name(dep);
                if !installed.contains(dn) && !sync_available.contains(dn) && !visited.contains(dn) {
                    queue.push_back((dn.to_string(), Some(name.clone())));
                }
            }

            for dep in &pkg.make_depends {
                let dn = dep_name(dep);
                if !installed.contains(dn) && !sync_available.contains(dn) && !visited.contains(dn) {
                    queue.push_back((dn.to_string(), Some(name.clone())));
                }
            }

            resolved.insert(name.clone(), pkg);
        }
    }

    let mut targets: Vec<AurTarget> = Vec::new();

    // Topological order: deps first
    let mut order = Vec::new();
    let mut topo_visited = HashSet::new();
    for name in names {
        topo_sort(&name.to_string(), &resolved, &mut topo_visited, &mut order);
    }
    // Also include transitive AUR deps
    for name in resolved.keys() {
        topo_sort(name, &resolved, &mut topo_visited, &mut order);
    }

    for name in &order {
        let Some(pkg) = resolved.get(name) else {
            continue;
        };

        let mut repo_deps = Vec::new();
        let mut aur_deps = Vec::new();
        let mut make_deps = Vec::new();

        for dep in &pkg.depends {
            let dn = dep_name(dep).to_string();
            if installed.contains(&dn) {
                continue;
            }
            if sync_available.contains(&dn) {
                repo_deps.push(dn);
            } else if resolved.contains_key(&dn) {
                aur_deps.push(dn);
            } else {
                repo_deps.push(dn);
            }
        }

        for dep in &pkg.make_depends {
            let dn = dep_name(dep).to_string();
            if installed.contains(&dn) {
                continue;
            }
            if sync_available.contains(&dn) || !resolved.contains_key(&dn) {
                make_deps.push(dn);
            } else {
                aur_deps.push(dn);
            }
        }

        targets.push(AurTarget {
            package: pkg.clone(),
            repo_depends: repo_deps,
            aur_depends: aur_deps,
            make_depends: make_deps,
        });
    }

    Ok(targets)
}

fn dep_name(dep: &str) -> &str {
    for op in [">=", "<=", "=", ">", "<"] {
        if let Some(pos) = dep.find(op) {
            return &dep[..pos];
        }
    }
    // Strip description after ": "
    if let Some(pos) = dep.find(": ") {
        return &dep[..pos];
    }
    dep
}

fn topo_sort(
    name: &str,
    packages: &HashMap<String, AurPackage>,
    visited: &mut HashSet<String>,
    order: &mut Vec<String>,
) {
    if visited.contains(name) {
        return;
    }
    visited.insert(name.to_string());

    if let Some(pkg) = packages.get(name) {
        for dep in &pkg.depends {
            let dn = dep_name(dep);
            if packages.contains_key(dn) {
                topo_sort(dn, packages, visited, order);
            }
        }
        for dep in &pkg.make_depends {
            let dn = dep_name(dep);
            if packages.contains_key(dn) {
                topo_sort(dn, packages, visited, order);
            }
        }
    }

    order.push(name.to_string());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(name: &str, base: &str, depends: &[&str], make_depends: &[&str]) -> AurTarget {
        AurTarget {
            package: serde_json::from_value(serde_json::json!({
                "Name": name,
                "Version": "1.0-1",
                "PackageBase": base,
                "PackageBaseID": 1,
                "NumVotes": 0,
                "Popularity": 0.0,
                "FirstSubmitted": 0,
                "LastModified": 0,
                "Depends": depends,
                "MakeDepends": make_depends,
            }))
            .unwrap(),
            repo_depends: Vec::new(),
            aur_depends: Vec::new(),
            make_depends: Vec::new(),
        }
    }

    fn group_names<'a>(groups: &[Vec<&'a AurPackage>]) -> Vec<Vec<&'a str>> {
        groups
            .iter()
            .map(|group| group.iter().map(|package| package.name.as_str()).collect())
            .collect()
    }

    #[test]
    fn group_same_base_exact_version_dependencies() {
        let targets = vec![
            target("split-cli", "split", &["split-lib=1.0-1"], &[]),
            target("split-lib", "split", &[], &["split-cli=1.0-1"]),
        ];
        let groups = group_aur_targets(&targets).unwrap();
        assert_eq!(group_names(&groups), vec![vec!["split-cli", "split-lib"]]);
        assert!(std::ptr::eq(groups[0][0], &targets[0].package));
        assert!(std::ptr::eq(groups[0][1], &targets[1].package));
    }

    #[test]
    fn group_interleaved_targets_uses_later_sibling_dependencies() {
        let targets = vec![
            target("split-cli", "split", &[], &[]),
            target("builder", "builder-base", &[], &[]),
            target("split-lib", "split", &["runtime>=1"], &["builder=1.0-1"]),
            target("runtime", "runtime-base", &[], &[]),
        ];
        assert_eq!(
            group_names(&group_aur_targets(&targets).unwrap()),
            vec![
                vec!["builder"],
                vec!["runtime"],
                vec!["split-cli", "split-lib"]
            ]
        );
    }

    #[test]
    fn group_empty_single_and_unselected_dependencies() {
        assert!(group_aur_targets(&[]).unwrap().is_empty());
        let targets = vec![target(
            "split-cli",
            "split",
            &["split-lib=1.0-1", "unselected>=2"],
            &["unselected-builder"],
        )];
        assert_eq!(
            group_names(&group_aur_targets(&targets).unwrap()),
            vec![vec!["split-cli"]]
        );
    }

    #[test]
    fn group_preserves_ready_base_order_and_deduplicates_packages() {
        let targets = vec![
            target("z-cli", "z", &[], &[]),
            target("a", "a", &[], &[]),
            target("z-lib", "z", &[], &[]),
            target("z-cli", "z", &[], &[]),
        ];
        assert_eq!(
            group_names(&group_aur_targets(&targets).unwrap()),
            vec![vec!["z-cli", "z-lib"], vec!["a"]]
        );
    }

    #[test]
    fn group_rejects_cross_base_cycle() {
        let targets = vec![
            target("independent", "independent", &[], &[]),
            target("a-cli", "base-a", &[], &[]),
            target("b", "base-b", &[], &["a-cli=1.0-1"]),
            target("a-lib", "base-a", &["b>=1"], &[]),
        ];
        match group_aur_targets(&targets).unwrap_err() {
            AurError::BuildFailed { pkg, message } => {
                assert_eq!(pkg, "base-a, base-b");
                assert!(message.contains("cross-base dependency cycle"));
                assert!(message.contains("base-a"));
                assert!(message.contains("base-b"));
            }
            error => panic!("expected build failure for dependency cycle, got {error}"),
        }
    }

    #[test]
    fn test_dep_name() {
        assert_eq!(dep_name("glibc>=2.27"), "glibc");
        assert_eq!(dep_name("openssl"), "openssl");
        assert_eq!(dep_name("pacman>6.1"), "pacman");
        assert_eq!(dep_name("sudo: privilege escalation"), "sudo");
    }
}
