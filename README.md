# pax

A lightweight package manager for Arch-based systems, written in Rust.

Package manager using pacman's configuration and database formats, with AUR support, dependency resolution, parallel downloads, and shell completions.

## Disclaimer

This program comes with no warranty. You must use this program at your own risk. Pacman-compatible package behavior is the goal, not a guarantee of full parity.

## Features

- **Pacman database compatibility** — reads pacman.conf, uses the same database format and mirrors
- **Dependency resolution** — automatic dependency resolution with topological sorting
- **Linked replacements** — removes each replaced package just before its related incoming action, instead of removing all replacements in advance
- **Parallel downloads** — concurrent package downloads with multi-mirror fallback
- **AUR and VAUR support** — choose a source to search, install and build packages via makepkg
- **Shell completions** — dynamic completions for bash, zsh, and fish with `[installed]` markers
- **Transaction hooks** — supports alpm hooks (PreTransaction / PostTransaction); reports incomplete maintenance instead of full success
- **Verified archive copies** — signature checks, final metadata and extraction use the same private temporary copy, independent of later source/cache changes
- **Archive preflight** — checks complete archive streams, metadata, architecture, links, and incompatible destination types before hooks
- **Scriptlets** — runs pre/post install/upgrade/remove scriptlets
- **Backup file handling** — preserves user-modified config files (`.pacnew` / `.pacsave`)
- **PGP signature verification** — verifies package signatures respecting SigLevel settings (global and per-repo)
- **File conflict detection** — checks for file conflicts between packages before extraction
- **Disk space checking** — verifies sufficient disk space before installation (when `CheckSpace` is enabled)
- **Privilege escalation** — automatically requests root via sudo/doas when needed
- **System integrity checks** — verify dependency completeness and file existence (like `pacman -Dk` / `-Dkk`)
- **IgnoreGroup / HoldPkg** — respects `IgnoreGroup` and `HoldPkg` from pacman.conf

## Installation

Requires Rust 1.85+ (edition 2024).

```bash
git clone https://github.com/denix666/pax.git
cd pax
cargo build --release
sudo cp target/release/pax /usr/local/bin/
```

## Usage

```
pax [OPTIONS] [COMMAND]
```

Most commands that modify the system (install, remove, upgrade, sync) will automatically request root privileges via sudo or doas if not already running as root.

### Commands

| Command | Alias | Description |
|---------|-------|-------------|
| `sync` | `y` | Synchronize package databases |
| `repo` | — | List, add, enable, disable or remove repositories |
| `install` | `S` | Install packages (resolves dependencies) |
| `remove` | `R` | Remove packages |
| `upgrade` | `u` | Upgrade installed packages |
| `downgrade` | — | Select and install older versions from local caches or Arch Linux Archive |
| `search` | `s` | Search sync databases for packages |
| `info` | `i` | Show detailed package information |
| `query` | `q` | Query installed packages |
| `files` | `f` | List files owned by a package |
| `owner` | `o` | Find which package owns a file |
| `local-install` | `U` | Install local package files (`.pkg.tar.zst`, `.pkg.tar.xz`, `.pkg.tar.gz`) |
| `clean` | `c` | Clean package cache |
| `check` | — | Check for missing dependencies |
| `check-files` | — | Check that all package files exist on disk |
| `aur-install` | — | Build and install packages from AUR or VAUR |
| `aur-upgrade` | — | Check foreign packages against the selected source and upgrade them |
| `aur-search` | — | Search the selected source (AUR or VAUR) |
| `remove-lock` | — | Remove a stale database lock file; refuses when an older active transaction record exists |

### Examples

```bash
# Synchronize databases
pax sync

# Install a package
pax install nginx

# Install with dry-run (no root needed)
pax install nginx --dry-run

# Download packages without installing
pax install nginx --download-only

# Reinstall a package
pax install nginx --reinstall

# Remove a package and its unused dependencies
pax remove nginx --recursive

# Upgrade all packages
pax upgrade

# Download upgrades without installing
pax upgrade --download-only

# Search for packages
pax search firefox

# Show package info (with install status)
pax info cowsay

# Query explicitly installed packages
pax query --explicit

# Find orphan packages
pax query --orphans

# Find which package owns a file
pax owner /usr/bin/vim

# Install a package from AUR
pax aur-install resistor

# Reinstall / update a specific AUR package
pax aur-install resistor --reinstall

# Install AUR package as root (not recommended)
pax aur-install resistor --allow-root

# Install a local package file
pax local-install ./package-1.0-1-x86_64.pkg.tar.zst

# Install multiple local packages at once
pax local-install pkg1.pkg.tar.zst pkg2.pkg.tar.zst

# Clean uninstalled packages from cache
pax clean

# Remove all cached packages
pax clean --all

# Upgrade all AUR packages
pax aur-upgrade

# Search AUR
pax aur-search telegram

# Check for missing dependencies (all packages)
pax check

# Check specific packages only
pax check vlc bash

# Check that all package files exist on disk
pax check-files

# Check files for specific packages
pax check-files bash glibc

# Remove a stale lock only after confirming no package manager is running and inspecting any interrupted changes
pax remove-lock
```


### Downgrading packages

```bash
# Choose an older version from a numbered table
pax downgrade mc

# Show available older versions without changing packages
pax downgrade mc --list

# Install an exact version or the newest available older version
pax downgrade 'mc=4.8.32-1'
pax downgrade mc --latest

# Explicitly include Arch Linux Archive on Manjaro
pax downgrade mc --with-ala
pax downgrade mc --ala-only

# Use only local archives, with an optional additional cache directory
pax downgrade mc --cached-only --cache-dir /path/to/cache

# Downgrade related packages together in one transaction
pax downgrade 'foo=1.0-1' 'foo-libs=1.0-1'

# Unattended selection and pinning
pax downgrade 'mc=4.8.32-1' --noconfirm --ignore=always
```

On Manjaro, the default source is the local cache. `--with-ala`, `--ala-only`, or an explicit
`--ala-url` enables Arch Linux Archive access. On other distributions both sources are
searched by default. ALA contains Arch packages, whose compatibility with Manjaro is not
guaranteed. Packages unavailable in ALA can still be selected from the local cache.

All configured `CacheDir` locations and their immediate subdirectories are searched.
`--prefer-cache` skips ALA when a matching older version exists locally. Duplicate versions
are combined and verified local archives are preferred. `--ala-url` accepts the archive
server root, normally `https://archive.archlinux.org`. Remote metadata is read with bounded
concurrency and a shared 60-second deadline so epoch values are included in version ordering.
Each selected ALA package download has a 300-second total timeout.

Only installed packages and strictly older versions are accepted. `--noconfirm` requires
an exact version or `--latest`; it never guesses an interactive selection. Selected packages
are checked and installed together, with normal dependency checks, backup handling, hooks
and scriptlets. Incompatible dependencies stop the transaction; additional dependency
versions are not selected automatically.

After success, `--ignore=prompt` (the default) asks whether to add each downgraded package
to `IgnorePkg`. `--ignore=always` adds them without prompting; `--ignore=never` leaves the
configuration unchanged. With `--noconfirm` or nonterminal input, `prompt` leaves it unchanged
and prints a reminder. Pins are written atomically into the selected configuration, before
Includes, preserving existing comments and included files. Normal upgrades can replace a
downgraded package unless it is pinned.

ALA downloads use the global package signature policy, including when reused from their
separate `pax-ala` cache. Other local archives use `LocalFileSigLevel`. Downloaded archive
identity and authoritative metadata versions are checked again under the database lock.

### Managing repositories

```bash
pax repo list
pax repo add myrepo 'https://packages.example.org/$repo/$arch'
pax repo disable myrepo
pax repo enable myrepo
pax repo remove myrepo
pax --config /path/to/pacman.conf repo list
```

`list` prints enabled repositories in priority order, including those loaded via
`Include`, followed by commented sections in the main file and the status of AUR and VAUR. It needs
neither root privileges nor downloaded databases.

Edits request root privileges and update the selected `pacman.conf` atomically.
The default is `/etc/pacman.conf`, shared with pacman. `add` appends an enabled
section with one HTTP(S) `Server` and inherits the global signature policy.
Quote URLs to keep `$repo` and `$arch` literal. Run `pax sync` with the same
global options after adding or enabling a repository.

`disable` comments out a section in place. `enable` also accepts manually
commented sections such as `#[multilib]` followed by `#Include = ...`.
`remove` asks for confirmation unless `--noconfirm` is supplied. It removes
the section's header and directives, leaving installed packages and cached
databases alone. Edit sections defined in included files directly. Ambiguous
names and edits that would affect other repositories are rejected.

### Choosing AUR or VAUR

```bash
pax repo enable vaur    # Switch from AUR to VAUR
pax repo list
pax aur-search yay
pax repo disable vaur   # Leave both sources off
pax repo enable aur     # Switch back to AUR
```

[VAUR](https://vaur.butterfly.so/) is an alternative AUR source, not a pacman
database. Use `repo enable vaur` directly; no `repo add` or `sync` is needed.
Enabling either source turns off the other. Disabling the active source leaves
both off. Disabling an inactive source does nothing.

`aur-search`, `aur-install`, `aur-upgrade`, dependency lookups, Git checkouts,
missing-package hints and shell suggestions use the selected source only.
There is no fallback if a package or source is unavailable. With both sources
off, the three `aur-*` commands are blocked and AUR hints and suggestions stop.
Build checkouts are separate: `$XDG_CACHE_HOME/pax/aur` and
`$XDG_CACHE_HOME/pax/vaur` (default cache root: `~/.cache`). Switching sources
does not remove existing checkouts or change installed packages.

`/etc/pax.conf` stores one setting: `AUR = true` (default, original AUR),
`AUR = vaur` or `AUR = false` (both off). With `--config`, pax uses `pax.conf`
beside the selected file. `--root` and `--dbpath` do not redirect these files.
Invalid or unreadable settings prevent queries. `aur` and `vaur` are built-in
names and cannot be added or removed. Binary repositories named `[aur]` or
`[vaur]` appear with brackets and must be managed directly in `pacman.conf`.

### Repository synchronization

Repository requests limit DNS resolution and connection establishment to 10 seconds each,
and sending the request and waiting for response headers to 15 seconds each. Each database
transfer has a 60-second total timeout, including reading the response body. Mirror attempts
for one repository share a 120-second budget, so a long mirror list cannot block sync indefinitely.
Failed mirrors are reported and the next mirror is tried while time remains.

If any repository cannot be synchronized, pax reports its name and the failure reason and
exits with a nonzero status. Other repositories can still finish updating. A failed download
preserves the previous database, if one exists.

Database signatures are checked according to `SigLevel` before a downloaded database
replaces the old one. Missing or unreadable configured databases are reported when loading
repositories, rather than silently excluding those repositories.

### Transaction behavior

Package changes share one executor and hold `DBPath/db.lck` before reading installed
state and planning changes, with a 30-second lock wait. Preflight checks archive identity,
metadata, architecture, paths, links, destination types, dependencies and file conflicts before
hooks. Installs and upgrades retain dependency order; replacement removals are linked to
incoming packages. Removed consumers precede their providers' removal or incompatible
upgrade; only the affected removals move earlier when their replacement links fall
later. Unrelated removals stay with their own replacements. Old versions of packages
being upgraded may temporarily lose dependencies; incoming packages and the final
state are validated separately. Dependency cycles do not push unrelated dependents
ahead of their providers, but steps within a cycle may have temporarily unsatisfied
dependencies. Configuration handling uses archive checksums as baselines for
`.pacnew`/`.pacsave`, preserving local edits across upgrades.

Install scripts and changelogs are retained in the local database with their archive
modification times. `.INSTALL`, `.MTREE` and `.CHANGELOG` entries are limited to
64 MiB each. Existing directories keep their metadata; differing archive permissions
produce a warning on stderr and in the operation log, rather than an automatic chmod.

An explicit archive directory can replace a symlink owned as a file by an upgraded
or linked-removed package, without modifying the link's target. Retained ownership
of the link, backup paths using it, and unproven cross-package symlink traversal
are rejected before hooks. A nonempty directory can become a file or link only
when every existing entry is owned and scheduled for obsolete-file cleanup before
replacement. Unknown files, retained contents, backup paths and unsafe alias
traversal block this conversion. Cleanup never recursively removes the directory;
extraction replaces it only after it is empty. Regular-file-to-directory conversion
remains unsupported.

Signature policy applies to fresh and cached archives; invalid cache entries can be replaced
by verified downloads. `Optional` permits missing, not invalid, signatures; `TrustedOnly`
requires a trusted signer. Keys are not automatically imported or trusted. Local archives
follow `LocalFileSigLevel`. Verification and extraction use the same private temporary
archive copies under `DBPath/.pax-prepared/`, requiring extra disk space. These are not
retained recovery copies; download-only operations do not create them.

Hooks support `AbortOnFail`, `Depends`, `NeedsTargets`, ordered exclusions and glob patterns.
Hooks and scriptlets run inside the selected root with working directory `/` and
`umask 022`, without changing the parent process's mask. A failing
`PreTransaction` hook with `AbortOnFail` stops application. Nonfatal hook/scriptlet failures
allow later maintenance but produce an error, not full success. After partial package
application, post-transaction hooks are not run against the complete planned target set.

**Transactions are not atomic:** failures or interruption can leave partial file/database
changes. There are no persistent transaction snapshots, automatic rollback or boot/crash
safety guarantees. Inspect processes, logs, package files and the database before retrying
or removing a lock. A small compatibility guard blocks changes, including cache cleaning
and `remove-lock`, if `DBPath/pax-transactions/active.json` remains from an older version.
Old records and saved data are not automatically deleted; resolve that interrupted operation
before manually retiring its marker. This guard does not track new transactions.

### Global Options

| Option | Description |
|--------|-------------|
| `--config <PATH>` | Path to pacman.conf (default: `/etc/pacman.conf`) |
| `--dbpath <PATH>` | Alternate database path |
| `--root <PATH>` | Alternate root directory; relocates implicit database and log paths |
| `--completions <SHELL>` | Generate shell completions (`bash`, `zsh`, `fish`) |

### Install / Upgrade Flags

| Flag | Description |
|------|-------------|
| `--dry-run` | Show what would be installed/upgraded without doing it |
| `-w`, `--download-only` | Download packages to cache without installing |
| `--noconfirm` | Skip confirmation prompt |
| `--needed` | Skip already installed up-to-date packages (install only) |
| `--reinstall` | Reinstall already installed packages (install only) |
| `--asdeps` | Install packages as dependencies (install only) |

### Remove Flags

| Flag | Description |
|------|-------------|
| `-s`, `--recursive` | Also remove unneeded dependencies |
| `--noconfirm` | Skip confirmation prompt |

### AUR Flags

| Flag | Description |
|------|-------------|
| `--skip-review` | Skip PKGBUILD review before building |
| `--noconfirm` | Skip confirmation prompt |
| `--reinstall` | Reinstall already installed AUR packages (`aur-install` only) |
| `--allow-root` | Allow building as root (not recommended) |

### Privilege Escalation

pax automatically detects and uses the available privilege escalation tool:

1. `PAX_SUDO` environment variable — if set, uses the specified tool
2. `sudo` — if available in PATH
3. `doas` — if available in PATH

Example: `PAX_SUDO=doas pax install nginx`

### pacman.conf Support

pax reads and respects the following pacman.conf directives:

| Directive | Description |
|-----------|-------------|
| `RootDir` | Installation root (default: `/`); overridden by `--root` |
| `DBPath` | Database location; overridden by `--dbpath` |
| `LogFile` | Operation log location |
| `GPGDir` | Keyring used for signature verification |
| `IgnorePkg` | Packages to skip during upgrades |
| `IgnoreGroup` | Package groups to skip during upgrades |
| `HoldPkg` | Packages that require extra confirmation before removal |
| `CheckSpace` | Verify sufficient disk space before installing |
| `SigLevel` | Package/database PGP signature requirements and trust (global and per-repo) |
| `LocalFileSigLevel` | Signature policy for local archives, inheriting unspecified global settings |
| `HookDir` | Custom hook directories replace the default `/etc/pacman.d/hooks`; later directories override earlier ones |
| `ParallelDownloads` | Number of concurrent downloads |
| `CacheDir` | Package cache directory |

With `--root` or `RootDir`, the implicit database and log paths become
`<root>/var/lib/pacman/` and `<root>/var/log/pax.log`. Explicit `--dbpath`/`DBPath` and
`LogFile` paths remain as supplied, even when equal to the usual defaults. `CacheDir`,
`GPGDir` and custom `HookDir` paths are not automatically prefixed with the root either;
`--root` alone does not relocate all configuration paths.

System hooks are loaded from `<root>/usr/share/libalpm/hooks`. Custom `HookDir` locations
(or the default `/etc/pacman.d/hooks`) are read as host paths, while hook commands execute
inside the selected root.

## Logging

pax logs operations with timestamps to `/var/log/pax.log` by default, or beneath the
selected root when `LogFile` is not explicitly configured:

```
[2026-10-01T12:00:00+0300] [PAX] Running 'pax upgrade'
[2026-10-01T12:00:01+0300] [PAX] transaction started
[2026-10-01T12:00:02+0300] [PAX] upgraded linux618 (6.18.18-1 -> 6.18.49-1)
[2026-10-01T12:01:00+0300] [PAX] transaction completed
[2026-10-01T12:01:00+0300] [PAX] running '60-depmod.hook'...
[2026-10-01T12:01:01+0300] [PAX-SCRIPTLET] [systemd] Creating group 'systemd-imds'...
```

An explicit `LogFile` in pacman.conf is used as supplied, without adding the selected root.

## Shell Completions

Generate and install completion scripts for your shell:

```bash
# Bash
pax --completions bash > ~/.local/share/bash-completion/completions/pax

# Zsh
pax --completions zsh > ~/.local/share/zsh/site-functions/_pax

# Fish
pax --completions fish > ~/.config/fish/completions/pax.fish
```

Completions include:
- Subcommands and flags
- Repository actions and names for `repo enable`, `repo disable` and `repo remove`
- Dynamic package name suggestions from sync databases, local database, and AUR
- `[installed]` markers next to already installed packages
- Installed package names for `downgrade`, with completion for `--ignore` values and cache directories
- Package suggestions respect `--config`, `--dbpath`, and `--root`

## Architecture

The project is organized as a Cargo workspace with modular library crates:

```
crates/
├── pax-core       Core types, version parsing, config parser
├── pax-alpm       ALPM database readers (local and sync)
├── pax-resolver   Dependency resolver and transaction builder
├── pax-exec       Execution engine (download, extract, install, hooks)
├── pax-aur        AUR RPC client and build engine
└── pax-cli        CLI binary (thin wrapper over library crates)
```

All core logic lives in library crates. The CLI is a thin wrapper, making the architecture suitable for alternative frontends.


## Contributing

Contributions are welcome! Please feel free to open an issue or submit a pull request.

## License

[MIT License](https://opensource.org/licenses/MIT)
