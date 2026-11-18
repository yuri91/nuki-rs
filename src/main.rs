/* nuki-smart-lock: Control a Nuki Smart Lock with the Bluetooth API in Rust.
 * Copyright (C) 2022  Yuri Iozzelli <y.iozzelli@gmail.com>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published
 * by the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

use std::fs;
use std::io::Write;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::error::ErrorKind;
use clap::{CommandFactory, Parser, Subcommand};
use nuki_smart_lock::message::LockActionKind;
use nuki_smart_lock::{AuthState, Nuki};
use serde::{Deserialize, Serialize};

/// Control a Nuki Smart Lock over Bluetooth
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// The name of the lock: required when pairing, to give it one, and
    /// optional afterwards if only one lock is paired
    #[arg(short, long, global = true, value_parser = parse_name)]
    name: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Pair with a Smart Lock and save the authorization under a name
    ///
    /// Put the lock in pairing mode first, by holding its button for 5 seconds.
    Pair {
        /// The Nuki ID of the lock: the 8 hexadecimal digits it advertises after "Nuki_"
        #[arg(value_parser = parse_lock_id)]
        lock_id: String,
    },
    /// List the paired locks
    List,
    #[command(flatten)]
    Lock(LockCommand),
}

/// The commands that act on a paired lock.
#[derive(Subcommand)]
enum LockCommand {
    /// Print the state of a lock
    Status,
    /// Lock the door
    Lock,
    /// Unlock the door
    Unlock,
    /// Unlock the door and pull the latch
    Unlatch,
    /// Unlock the door, then lock it again after a while
    LockNGo {
        /// Also pull the latch
        #[arg(long)]
        unlatch: bool,
    },
    /// Lock the door with all the turns, even if set up to lock with one
    FullLock,
    /// Print the configuration of a lock
    Config,
    /// Print the advanced configuration of a lock
    AdvancedConfig,
    /// Print the battery report of a lock
    Battery,
}

/// What is saved about a paired lock.
#[derive(Serialize, Deserialize)]
struct Profile {
    lock_id: String,
    auth: AuthState,
}

/// Names become file names, so only a safe set of characters is allowed.
fn parse_name(name: &str) -> Result<String, String> {
    let valid = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    if name.is_empty() || !name.chars().all(valid) {
        return Err("use only letters, digits, '-' and '_'".into());
    }
    Ok(name.to_owned())
}

fn parse_lock_id(id: &str) -> Result<String, String> {
    if id.len() != 8 || !id.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("expected 8 hexadecimal digits, like 2E5F0EFC".into());
    }
    Ok(id.to_ascii_uppercase())
}

/// `$XDG_DATA_HOME/nuki-smart-lock`, or the platform's equivalent.
fn profile_dir() -> Result<PathBuf> {
    let dir = dirs::data_dir().context("cannot determine the user's data directory")?;
    Ok(dir.join(env!("CARGO_PKG_NAME")))
}

fn profile_path(name: &str) -> Result<PathBuf> {
    Ok(profile_dir()?.join(format!("{name}.json")))
}

/// The names of the paired locks, sorted. Files that `pair` could not have
/// written are not profiles and are skipped.
fn profile_names() -> Result<Vec<String>> {
    let dir = profile_dir()?;
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err).with_context(|| format!("cannot read {}", dir.display())),
    };
    let mut names = Vec::new();
    for entry in entries {
        let path = entry
            .with_context(|| format!("cannot read {}", dir.display()))?
            .path();
        let is_json = path.extension().is_some_and(|ext| ext == "json");
        let stem = path.file_stem().and_then(|stem| stem.to_str());
        if let Some(name) = stem.filter(|_| is_json).and_then(|s| parse_name(s).ok()) {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

/// Picks the lock to use: the one asked for, or else the only one there is.
fn resolve_name(requested: Option<String>, paired: &[String]) -> Result<String> {
    match (requested, paired) {
        (Some(name), _) => Ok(name),
        (None, []) => bail!("no lock is paired: run the 'pair' command first"),
        (None, [only]) => Ok(only.clone()),
        (None, many) => bail!(
            "several locks are paired, choose one with --name: {}",
            many.join(", ")
        ),
    }
}

fn load_profile(name: &str) -> Result<Profile> {
    let path = profile_path(name)?;
    let json = match fs::read_to_string(&path) {
        Ok(json) => json,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            bail!(
                "no lock named '{name}': pair it first ({} not found)",
                path.display()
            )
        }
        Err(err) => return Err(err).with_context(|| format!("cannot read {}", path.display())),
    };
    serde_json::from_str(&json).with_context(|| format!("cannot parse {}", path.display()))
}

/// Saves a new profile, refusing to replace an existing one: its key is the
/// only way to use that authorization.
fn save_profile(name: &str, profile: &Profile) -> Result<PathBuf> {
    let path = profile_path(name)?;
    let dir = path.parent().expect("the profile path has a parent");
    fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        // The file holds a private key.
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    file.write_all(serde_json::to_string_pretty(profile)?.as_bytes())
        .with_context(|| format!("cannot write {}", path.display()))?;
    Ok(path)
}

/// Disconnects without hiding the result of the operation that came before.
async fn disconnect(nuki: Nuki) {
    if let Err(err) = nuki.disconnect().await {
        log::warn!("Failed to disconnect: {err}");
    }
}

/// Carries out a command on a connected lock.
async fn run(nuki: &mut Nuki, command: LockCommand) -> Result<()> {
    match command {
        LockCommand::Status => println!("{:#?}", nuki.read_keyturner_states().await?),
        LockCommand::Lock => nuki.lock_action(LockActionKind::Lock).await?,
        LockCommand::Unlock => nuki.lock_action(LockActionKind::Unlock).await?,
        LockCommand::Unlatch => nuki.lock_action(LockActionKind::Unlatch).await?,
        LockCommand::LockNGo { unlatch: false } => {
            nuki.lock_action(LockActionKind::LockNGo).await?
        }
        LockCommand::LockNGo { unlatch: true } => {
            nuki.lock_action(LockActionKind::LockNGoWithUnlatch).await?
        }
        LockCommand::FullLock => nuki.lock_action(LockActionKind::FullLock).await?,
        LockCommand::Config => println!("{:#?}", nuki.read_config().await?),
        LockCommand::AdvancedConfig => println!("{:#?}", nuki.read_advanced_config().await?),
        LockCommand::Battery => println!("{:#?}", nuki.read_battery_report().await?),
    }
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    // Progress is logged to stderr; RUST_LOG overrides the level.
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    match cli.command {
        Command::Pair { lock_id } => {
            let Some(name) = cli.name else {
                Cli::command()
                    .error(
                        ErrorKind::MissingRequiredArgument,
                        "pairing needs a name for the lock: pass --name <NAME>",
                    )
                    .exit()
            };
            let path = profile_path(&name)?;
            if path.exists() {
                bail!("a lock named '{name}' already exists ({})", path.display());
            }
            let nuki = Nuki::pair(&lock_id).await?;
            let profile = Profile {
                lock_id,
                auth: nuki.get_auth(),
            };
            disconnect(nuki).await;
            let path = save_profile(&name, &profile)?;
            log::info!("Saved the authorization to {}", path.display());
            Ok(())
        }
        Command::List => {
            for name in profile_names()? {
                println!("{name}\t{}", load_profile(&name)?.lock_id);
            }
            Ok(())
        }
        Command::Lock(command) => {
            let name = resolve_name(cli.name, &profile_names()?)?;
            let profile = load_profile(&name)?;
            let mut nuki = Nuki::with_auth(&profile.lock_id, profile.auth).await?;
            let result = run(&mut nuki, command).await;
            disconnect(nuki).await;
            result
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(parse_name("front-door_2").unwrap(), "front-door_2");
        for bad in ["", "a b", "../etc", "a/b", "a.json"] {
            assert!(parse_name(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn lock_ids() {
        assert_eq!(parse_lock_id("2e5f0efc").unwrap(), "2E5F0EFC");
        for bad in ["", "2E5F0EF", "2E5F0EFC0", "Nuki_2E5", "2E5F0EFG"] {
            assert!(parse_lock_id(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn profile_file_name() {
        let path = profile_path("home").unwrap();
        assert!(path.ends_with("nuki-smart-lock/home.json"));
    }

    #[test]
    fn name_inference() {
        let names = |n: &[&str]| n.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let (none, one, two) = (names(&[]), names(&["home"]), names(&["home", "office"]));
        // An explicit name always wins, even if no such lock is paired.
        assert_eq!(resolve_name(Some("x".into()), &two).unwrap(), "x");
        assert_eq!(resolve_name(None, &one).unwrap(), "home");
        assert!(resolve_name(None, &none).is_err());
        let err = resolve_name(None, &two).unwrap_err().to_string();
        assert!(err.contains("home, office"), "{err}");
    }
}
