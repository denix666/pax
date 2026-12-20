use std::collections::{HashMap, HashSet};
use std::path::Path;

use anyhow::Result;
use indicatif::MultiProgress;
use pax_alpm::db::DatabaseHandle;
use pax_core::config::SigLevel;
use pax_exec::prepared::prepare_downloaded_packages;
use pax_exec::{DownloadTarget, InstallContext, execute_transaction};
use pax_resolver::{
    ConcretePool, ResolveError, ResolveOptions, build_transaction, resolve, topological_sort,
};

use super::{SyncInfo, collect_old_backup_md5, collect_old_install_scripts, confirm};
use crate::output::print_transaction;

pub fn run(
    db: &mut DatabaseHandle,
    config_path: &Path,
    packages: &[String],
    dry_run: bool,
    download_only: bool,
    noconfirm: bool,
    needed: bool,
    reinstall: bool,
    asdeps: bool,
) -> Result<()> {
    if !dry_run {
        super::ensure_root();
    }

    if packages.is_empty() {
        anyhow::bail!("no targets specified");
    }

    let _lock = if dry_run {
        None
    } else {
        Some(
            pax_alpm::DbLock::acquire(&db.config.db_path)
                .map_err(|e| anyhow::anyhow!("failed to acquire db lock: {e}"))?,
        )
    };
    db.invalidate();
    db.ensure_both()?;

    if needed {
        let mut filtered = Vec::new();
        for name in packages {
            let local_ver = db.local_info(name)?.map(|p| p.info.version.clone());
            if let Some(lv) = local_ver {
                let sync_ver = db.sync_info(name)?.map(|p| p.info.version.clone());
                if let Some(sv) = sync_ver {
                    if sv > lv {
                        filtered.push(name.clone());
                    } else {
                        eprintln!("{name} is up to date -- skipping");
                    }
                } else {
                    filtered.push(name.clone());
                }
            } else {
                filtered.push(name.clone());
            }
        }
        if filtered.is_empty() {
            println!("there is nothing to do");
            return Ok(());
        }
        return run_inner(
            db,
            config_path,
            &filtered,
            dry_run,
            download_only,
            noconfirm,
            reinstall,
            asdeps,
        );
    }

    run_inner(
        db,
        config_path,
        packages,
        dry_run,
        download_only,
        noconfirm,
        reinstall,
        asdeps,
    )
}

fn run_inner(
    db: &mut DatabaseHandle,
    config_path: &Path,
    packages: &[String],
    dry_run: bool,
    download_only: bool,
    noconfirm: bool,
    reinstall: bool,
    asdeps: bool,
) -> Result<()> {
    let mut ignored: HashSet<String> = db.config.ignore_pkgs.iter().cloned().collect();
    let ignore_groups: HashSet<String> = db.config.ignore_groups.iter().cloned().collect();
    let capacity = db.sync()?.package_count() + db.local()?.len();

    let installed = db.installed_packages()?;
    if !ignore_groups.is_empty() {
        for pkg in &installed {
            if pkg.info.groups.iter().any(|g| ignore_groups.contains(g)) {
                ignored.insert(pkg.info.name.clone());
            }
        }
    }

    let mut pool = ConcretePool::with_capacity(ignored, capacity);

    for pkg in installed {
        pool.add_local(pkg.info.clone());
    }

    let global_sig_level = db.config.sig_level.package;
    let repo_sig_levels: HashMap<String, SigLevel> = db
        .config
        .repos
        .iter()
        .map(|r| {
            let level = r.sig_level.map(|s| s.package).unwrap_or(global_sig_level);
            (r.name.clone(), level)
        })
        .collect();

    let sync_pkgs = db.sync_packages_with_repo_index()?;
    let mut sync_map: HashMap<String, SyncInfo> = HashMap::with_capacity(sync_pkgs.len());

    for (pkg, idx) in &sync_pkgs {
        sync_map.entry(pkg.info.name.clone()).or_insert_with(|| {
            let sig_level = repo_sig_levels
                .get(&pkg.repository)
                .copied()
                .unwrap_or(global_sig_level);
            SyncInfo {
                compressed_size: pkg.compressed_size,
                installed_size: pkg.installed_size,
                repository: pkg.repository.clone(),
                filename: pkg.filename.clone(),
                sha256sum: pkg.sha256sum.clone(),
                sig_level,
            }
        });
        pool.add_sync(pkg.info.clone(), *idx);
    }

    let options = ResolveOptions {
        reinstall,
        ..ResolveOptions::default()
    };
    let mut resolved = resolve(&pool, packages, &options).map_err(|e| {
        if let ResolveError::TargetNotFound { ref name } = e {
            let source = match crate::aur_source(config_path) {
                Ok(Some(source)) => source,
                Ok(None) => return anyhow::anyhow!("{e}"),
                Err(err) => return err.context(e.to_string()),
            };
            if let Ok(results) = pax_aur::rpc::info(source, &[name.as_str()]) {
                if !results.is_empty() {
                    return anyhow::anyhow!(
                        "{e}\n  hint: found in {source} — install with: pax aur-install {name}"
                    );
                }
            }
        }
        anyhow::anyhow!("{e}")
    })?;

    topological_sort(&pool, &mut resolved);

    let sync_sizes: HashMap<String, (u64, u64, String)> = sync_map
        .iter()
        .map(|(k, v)| {
            (
                k.clone(),
                (v.compressed_size, v.installed_size, v.repository.clone()),
            )
        })
        .collect();

    let explicit_targets: &[String] = if asdeps { &[] } else { packages };
    let tx = build_transaction(
        &pool,
        &resolved,
        explicit_targets,
        &|name| {
            sync_sizes
                .get(name)
                .map(|(c, i, _)| (*c, *i))
                .unwrap_or((0, 0))
        },
        reinstall,
    )?;

    if tx.is_empty() {
        for name in packages {
            if let Ok(Some(pkg)) = db.local_info(name) {
                eprintln!(
                    "{name} {} is already installed (use --reinstall to reinstall)",
                    pkg.info.version
                );
            }
        }
        return Ok(());
    }

    print_transaction(&tx, &sync_sizes);

    if dry_run {
        return Ok(());
    }

    if !noconfirm && !confirm("\nProceed with installation? [Y/n]")? {
        println!("Installation cancelled.");
        return Ok(());
    }

    let repo_servers: HashMap<String, Vec<String>> = db
        .config
        .repos
        .iter()
        .map(|r| (r.name.clone(), r.servers.clone()))
        .collect();

    let mut targets: Vec<DownloadTarget> = Vec::new();

    let pkg_names: Vec<String> = tx
        .installs
        .iter()
        .map(|i| i.name.clone())
        .chain(tx.upgrades.iter().map(|u| u.name.clone()))
        .collect();

    for name in &pkg_names {
        let Some(info) = sync_map.get(name) else {
            continue;
        };

        let servers = repo_servers
            .get(&info.repository)
            .cloned()
            .unwrap_or_default();

        targets.push(DownloadTarget {
            name: name.clone(),
            filename: info.filename.clone(),
            expected_sha256: info.sha256sum.clone(),
            compressed_size: info.compressed_size,
            mirrors: servers,
            sig_level: info.sig_level,
            sig_trust: db
                .config
                .repos
                .iter()
                .find(|repo| repo.name == info.repository)
                .and_then(|repo| repo.sig_level)
                .unwrap_or(db.config.sig_level)
                .package_trust,
        });
    }

    let cache_dir = &db.config.cache_dirs[0];
    std::fs::create_dir_all(cache_dir)?;

    println!();
    let multi = MultiProgress::new();
    let downloaded = pax_exec::download_packages(
        &targets,
        cache_dir,
        db.config.parallel_downloads,
        &multi,
        &db.config.gpg_dir,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;

    println!(
        "\n{} package(s) downloaded to {}",
        downloaded.len(),
        cache_dir.display()
    );

    if download_only {
        return Ok(());
    }

    let prepared = prepare_downloaded_packages(
        &downloaded,
        &targets,
        &db.config.db_path,
        &db.config.gpg_dir,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;

    let old_install_scripts = collect_old_install_scripts(&db.config.db_path, &tx);
    let old_backup_md5 = collect_old_backup_md5(&db.config.db_path, &tx);

    let mut logger = pax_exec::PaxLogger::open(&db.config.log_file);

    let mut ctx = InstallContext {
        root_dir: &db.config.root_dir,
        db_path: &db.config.db_path,
        architecture: &db.config.architecture,
        downloaded: &prepared,
        old_install_scripts: &old_install_scripts,
        old_backup_md5: &old_backup_md5,
        hook_dirs: &db.config.hook_dirs,
        check_space: db.config.check_space,
        logger: &mut logger,
    };

    let result = execute_transaction(&tx, &mut ctx);
    db.invalidate();
    result.map_err(|e| anyhow::anyhow!("{e}"))?;

    let total = tx.installs.len() + tx.upgrades.len();
    println!("{total} package(s) installed successfully.");

    Ok(())
}
