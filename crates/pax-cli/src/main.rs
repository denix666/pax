mod cli;
mod commands;
mod completions;
mod output;

use anyhow::{Context, Result};
use clap::Parser;

use pax_alpm::db::DatabaseHandle;
use pax_core::config::PacmanConfig;
use pax_core::settings::AurSource;

use cli::{Cli, Command};

fn aur_source(config: &std::path::Path) -> Result<Option<AurSource>> {
    pax_core::settings::aur_source(config).with_context(|| {
        format!(
            "failed to read AUR setting from {}",
            pax_core::settings::path_for(config).display()
        )
    })
}

fn reset_sigpipe() {
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

fn main() -> Result<()> {
    reset_sigpipe();
    let cli = Cli::parse();

    if let Some(ref shell) = cli.completions {
        return completions::generate(shell);
    }

    if let Some(ref source) = cli.pkg_list {
        return completions::list_packages(&cli.config, source, cli.dbpath.as_deref(), cli.root.as_deref());
    }

    let Some(ref command) = cli.command else {
        eprintln!("error: no command specified (use --help for usage)");
        std::process::exit(1);
    };

    let selected_source = || {
        aur_source(&cli.config)?.context(
            "AUR is disabled; run 'pax repo enable aur' or 'pax repo enable vaur' with the same global options",
        )
    };

    let mut config = PacmanConfig::load(&cli.config)
        .with_context(|| format!("failed to load {}", cli.config.display()))?;

    config.apply_path_overrides(cli.root.as_deref(), cli.dbpath.as_deref());

    let mut db = DatabaseHandle::new(config);

    // The journal gate must precede logging and even the missing-lock fast path.
    if matches!(command, Command::RemoveLock) {
        commands::ensure_root();
        pax_alpm::lock::ensure_no_active_transaction(&db.config.db_path)?;
    }

    // Repository edits log only validated names, never raw server URLs.
    if !matches!(command, Command::Repo(_)) {
        let mut logger = pax_exec::PaxLogger::open(&db.config.log_file);
        let args: Vec<String> = std::env::args().skip(1).collect();
        logger.log_command(&args);
    }

    match command {
        Command::Repo(action) => commands::repo::run(&db.config, &cli.config, action),
        Command::Downgrade(args) => commands::downgrade::run(&mut db, &cli.config, args),
        Command::Search { query } => commands::search::run(&mut db, query),
        Command::Info { package, local } => commands::info::run(&mut db, package, *local),
        Command::Query {
            explicit,
            orphans,
            filter,
        } => commands::query::run(&mut db, *explicit, *orphans, filter.as_deref()),
        Command::Files { package } => commands::files::run(&mut db, package),
        Command::Owner { file } => commands::owner::run(&mut db, file),
        Command::Remove {
            packages,
            noconfirm,
            recursive,
        } => commands::remove::run(&mut db, packages, *noconfirm, *recursive),
        Command::LocalInstall {
            files,
            noconfirm,
        } => commands::localinstall::run(&mut db, files, *noconfirm),
        Command::Install {
            packages,
            dry_run,
            download_only,
            noconfirm,
            needed,
            reinstall,
            asdeps,
        } => commands::install::run(
            &mut db, &cli.config, packages, *dry_run, *download_only, *noconfirm, *needed,
            *reinstall, *asdeps,
        ),
        Command::AurInstall {
            packages,
            skip_review,
            noconfirm,
            allow_root,
            reinstall,
        } => commands::aur::run(&mut db, selected_source()?, packages, *skip_review, *noconfirm, *allow_root, *reinstall),
        Command::AurUpgrade {
            skip_review,
            noconfirm,
            allow_root,
        } => commands::aur_upgrade::run(&mut db, selected_source()?, *skip_review, *noconfirm, *allow_root),
        Command::AurSearch { query } => commands::aur_search::run(selected_source()?, query),
        Command::Check { packages } => commands::check::run_deps(&mut db, packages),
        Command::CheckFiles { packages } => {
            let root_dir = db.config.root_dir.clone();
            commands::check::run_files(&mut db, &root_dir, packages)
        }
        Command::Clean { all, noconfirm } => commands::clean::run(&mut db, *all, *noconfirm),
        Command::Sync => commands::sync::run(&mut db),
        Command::Upgrade { dry_run, download_only, noconfirm } => {
            commands::upgrade::run(&mut db, *dry_run, *download_only, *noconfirm)
        }
        Command::RemoveLock => {
            let lock_path = db.config.db_path.join("db.lck");
            if !lock_path.exists() {
                println!("No lock file found.");
                return Ok(());
            }
            eprintln!("warning: removing {}", lock_path.display());
            eprintln!("  This is dangerous if another package manager is currently running.");
            eprintln!("  Only proceed if you are sure no other instance is active.");
            if commands::confirm_default_no("  Remove lock file? [y/N]")? {
                std::fs::remove_file(&lock_path)?;
                println!("Lock file removed.");
            } else {
                println!("Cancelled.");
            }
            Ok(())
        }
    }
}
