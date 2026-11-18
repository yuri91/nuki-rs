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
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::error::ErrorKind;
use clap::{CommandFactory, Parser, Subcommand};
use nuki_smart_lock::message::{AdvancedSettings, BatteryType, ButtonAction, LockActionKind};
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
    /// The security PIN of the lock, for the commands that change its
    /// settings. Not needed once saved with the 'pin' command
    #[arg(long, global = true, value_parser = parse_pin)]
    pin: Option<u16>,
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
    /// Check the security PIN of a lock and save it, so that --pin can be omitted
    Pin {
        /// The security PIN: the 4 digits set in the Nuki app
        #[arg(
            value_name = "PIN",
            value_parser = parse_pin,
            required_unless_present = "forget",
            conflicts_with = "forget"
        )]
        new_pin: Option<u16>,
        /// Remove the saved PIN instead
        #[arg(long)]
        forget: bool,
    },
    #[command(flatten)]
    Lock(LockCommand),
    #[command(flatten)]
    Admin(AdminCommand),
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

/// The commands that need the security PIN of a paired lock.
#[derive(Subcommand)]
enum AdminCommand {
    /// Restart the lock
    Reboot,
    /// Change the advanced configuration of a lock, and print the result
    ///
    /// Settings that are not given keep their value.
    SetAdvancedConfig(AdvancedArgs),
}

/// The advanced settings that can be changed, named like the fields they set.
#[derive(clap::Args, Default, PartialEq)]
struct AdvancedArgs {
    /// How long lock 'n' go leaves the door unlocked, in seconds
    #[arg(long, value_name = "SECONDS")]
    lock_n_go_timeout: Option<u8>,
    /// What one press of the button does
    #[arg(long, value_name = "ACTION", value_parser = parse_button_action)]
    single_button_press_action: Option<ButtonAction>,
    /// What two presses of the button do
    #[arg(long, value_name = "ACTION", value_parser = parse_button_action)]
    double_button_press_action: Option<ButtonAction>,
    /// Whether the cylinder can be turned from outside without the lock noticing
    #[arg(long, value_name = "BOOL")]
    detached_cylinder: Option<bool>,
    /// The kind of batteries in the lock: alkali, accumulators or lithium
    #[arg(long, value_name = "TYPE", value_parser = parse_battery_type)]
    battery_type: Option<BatteryType>,
    /// Whether the lock guesses the battery type by itself
    #[arg(long, value_name = "BOOL")]
    automatic_battery_type_detection: Option<bool>,
    /// How long the latch is held when unlatching, in seconds
    #[arg(long, value_name = "SECONDS")]
    unlatch_duration: Option<u8>,
    /// Whether the lock locks itself some time after being unlocked
    #[arg(long, value_name = "BOOL")]
    auto_lock_enabled: Option<bool>,
    /// How long after being unlocked the lock locks itself, in seconds
    #[arg(long, value_name = "SECONDS")]
    auto_lock_timeout: Option<u16>,
    /// Whether auto unlock is turned off
    #[arg(long, value_name = "BOOL")]
    auto_unlock_disabled: Option<bool>,
    /// Whether night mode is on
    #[arg(long, value_name = "BOOL")]
    nightmode_enabled: Option<bool>,
    /// When night mode starts
    #[arg(long, value_name = "HH:MM", value_parser = parse_time)]
    nightmode_start_time: Option<[u8; 2]>,
    /// When night mode ends
    #[arg(long, value_name = "HH:MM", value_parser = parse_time)]
    nightmode_end_time: Option<[u8; 2]>,
    /// Whether auto lock is on during night mode
    #[arg(long, value_name = "BOOL")]
    nightmode_auto_lock_enabled: Option<bool>,
    /// Whether auto unlock is off during night mode
    #[arg(long, value_name = "BOOL")]
    nightmode_auto_unlock_disabled: Option<bool>,
    /// Whether the door is locked when night mode starts
    #[arg(long, value_name = "BOOL")]
    nightmode_immediate_lock_on_start: Option<bool>,
}

impl AdvancedArgs {
    fn apply(self, settings: &mut AdvancedSettings) {
        macro_rules! apply {
            ($($field:ident),* $(,)?) => {
                $(if let Some(value) = self.$field {
                    settings.$field = value;
                })*
            };
        }
        apply!(
            lock_n_go_timeout,
            single_button_press_action,
            double_button_press_action,
            detached_cylinder,
            battery_type,
            automatic_battery_type_detection,
            unlatch_duration,
            auto_lock_enabled,
            auto_lock_timeout,
            auto_unlock_disabled,
            nightmode_enabled,
            nightmode_start_time,
            nightmode_end_time,
            nightmode_auto_lock_enabled,
            nightmode_auto_unlock_disabled,
            nightmode_immediate_lock_on_start,
        );
    }
}

/// What is saved about a paired lock.
#[derive(Serialize, Deserialize)]
struct Profile {
    lock_id: String,
    auth: AuthState,
    /// The security PIN, if the user chose to save it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pin: Option<u16>,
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

fn parse_battery_type(s: &str) -> Result<BatteryType, String> {
    match s {
        "alkali" => Ok(BatteryType::Alkali),
        "accumulators" => Ok(BatteryType::Accumulators),
        "lithium" => Ok(BatteryType::Lithium),
        _ => Err("expected alkali, accumulators or lithium".into()),
    }
}

fn parse_button_action(s: &str) -> Result<ButtonAction, String> {
    match s {
        "no-action" => Ok(ButtonAction::NoAction),
        "intelligent" => Ok(ButtonAction::Intelligent),
        "unlock" => Ok(ButtonAction::Unlock),
        "lock" => Ok(ButtonAction::Lock),
        "unlatch" => Ok(ButtonAction::Unlatch),
        "lock-n-go" => Ok(ButtonAction::LockNGo),
        "show-status" => Ok(ButtonAction::ShowStatus),
        _ => Err(
            "expected no-action, intelligent, unlock, lock, unlatch, lock-n-go or show-status"
                .into(),
        ),
    }
}

/// A time of the day as the lock wants it: hour and minute.
fn parse_time(s: &str) -> Result<[u8; 2], String> {
    let parse = |part: &str, max: u8| {
        let digits = part.len() == 2 && part.chars().all(|c| c.is_ascii_digit());
        part.parse().ok().filter(|&n| digits && n <= max)
    };
    s.split_once(':')
        .and_then(|(hour, minute)| Some([parse(hour, 23)?, parse(minute, 59)?]))
        .ok_or_else(|| "expected a time like 22:30".into())
}

fn parse_pin(pin: &str) -> Result<u16, String> {
    if pin.len() != 4 || !pin.chars().all(|c| c.is_ascii_digit()) {
        return Err("expected 4 digits".into());
    }
    Ok(pin.parse().expect("4 digits fit"))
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

/// Creates a file only its owner can read: profiles hold a private key.
fn create_private(path: &Path) -> std::io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Saves a new profile, refusing to replace an existing one: its key is the
/// only way to use that authorization.
fn save_profile(name: &str, profile: &Profile) -> Result<PathBuf> {
    let path = profile_path(name)?;
    let dir = path.parent().expect("the profile path has a parent");
    fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let mut file =
        create_private(&path).with_context(|| format!("cannot create {}", path.display()))?;
    file.write_all(serde_json::to_string_pretty(profile)?.as_bytes())
        .with_context(|| format!("cannot write {}", path.display()))?;
    Ok(path)
}

/// Replaces an existing profile, going through a temporary file so that a
/// failure cannot leave it half written.
fn update_profile(name: &str, profile: &Profile) -> Result<()> {
    let path = profile_path(name)?;
    let tmp = path.with_extension("json.tmp");
    let write = || -> std::io::Result<()> {
        match fs::remove_file(&tmp) {
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => return Err(err),
            _ => {}
        }
        let mut file = create_private(&tmp)?;
        file.write_all(serde_json::to_string_pretty(profile)?.as_bytes())?;
        file.sync_all()?;
        fs::rename(&tmp, &path)
    };
    write().with_context(|| format!("cannot update {}", path.display()))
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

/// Carries out a command that needs the security PIN on a connected lock.
async fn run_admin(nuki: &mut Nuki, pin: u16, command: AdminCommand) -> Result<()> {
    match command {
        AdminCommand::Reboot => nuki.reboot(pin).await?,
        AdminCommand::SetAdvancedConfig(args) => {
            let mut settings = nuki.read_advanced_config().await?.settings;
            args.apply(&mut settings);
            nuki.set_advanced_config(pin, settings).await?;
            println!("{:#?}", nuki.read_advanced_config().await?);
        }
    }
    Ok(())
}

/// Connects to a lock for the time it takes to do `f`.
async fn with_lock<T>(profile: &Profile, f: impl AsyncFnOnce(&mut Nuki) -> Result<T>) -> Result<T> {
    let mut nuki = Nuki::with_auth(&profile.lock_id, profile.auth.clone()).await?;
    let result = f(&mut nuki).await;
    disconnect(nuki).await;
    result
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
                pin: None,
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
        command => {
            let name = resolve_name(cli.name, &profile_names()?)?;
            let mut profile = load_profile(&name)?;
            match command {
                Command::Pair { .. } | Command::List => unreachable!("handled above"),
                Command::Pin { new_pin: None, .. } => {
                    profile.pin = None;
                    update_profile(&name, &profile)?;
                    log::info!("Removed the saved PIN of '{name}'");
                    Ok(())
                }
                Command::Pin {
                    new_pin: Some(pin), ..
                } => {
                    with_lock(&profile, async |nuki| {
                        Ok(nuki.verify_security_pin(pin).await?)
                    })
                    .await
                    .context("the PIN was not saved")?;
                    profile.pin = Some(pin);
                    update_profile(&name, &profile)?;
                    log::info!("The PIN is right: saved it for '{name}'");
                    Ok(())
                }
                Command::Lock(command) => {
                    with_lock(&profile, async |nuki| run(nuki, command).await).await
                }
                Command::Admin(AdminCommand::SetAdvancedConfig(args))
                    if args == AdvancedArgs::default() =>
                {
                    Cli::command()
                        .error(
                            ErrorKind::MissingRequiredArgument,
                            "give at least one setting to change, see --help",
                        )
                        .exit()
                }
                Command::Admin(command) => {
                    let Some(pin) = cli.pin.or(profile.pin) else {
                        Cli::command()
                            .error(
                                ErrorKind::MissingRequiredArgument,
                                "this command needs the security PIN: pass --pin <PIN>, \
                                 or save it with the 'pin' command",
                            )
                            .exit()
                    };
                    with_lock(&profile, async |nuki| run_admin(nuki, pin, command).await).await
                }
            }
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

    #[test]
    fn pins() {
        assert_eq!(parse_pin("1234").unwrap(), 1234);
        assert_eq!(parse_pin("0042").unwrap(), 42);
        for bad in ["", "123", "12345", "12a4", "-123", "+123"] {
            assert!(parse_pin(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn profile_pin_is_optional() {
        let json = r#"{
            "lock_id": "2E5F0EFC",
            "auth": {"pubkey": [], "privkey": [], "nuki_pubkey": [], "auth_id": 1}
        }"#
        .replace("[]", &format!("{:?}", [0u8; 32]));
        let mut profile: Profile = serde_json::from_str(&json).unwrap();
        assert_eq!(profile.pin, None);
        assert!(!serde_json::to_string(&profile).unwrap().contains("pin"));
        profile.pin = Some(42);
        let json = serde_json::to_string(&profile).unwrap();
        assert_eq!(
            serde_json::from_str::<Profile>(&json).unwrap().pin,
            Some(42)
        );
    }

    #[test]
    fn times() {
        assert_eq!(parse_time("22:30").unwrap(), [22, 30]);
        assert_eq!(parse_time("00:00").unwrap(), [0, 0]);
        for bad in [
            "", "22", "24:00", "22:60", "2:30", "22:3", "+2:30", "22:30:00",
        ] {
            assert!(parse_time(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn advanced_args() {
        let parse = |args: &[&str]| {
            Cli::try_parse_from([&["nuki-smart-lock", "set-advanced-config"], args].concat())
        };
        let Ok(Command::Admin(AdminCommand::SetAdvancedConfig(args))) =
            parse(&[]).map(|c| c.command)
        else {
            panic!("did not parse");
        };
        assert!(args == AdvancedArgs::default(), "nothing to change");
        assert!(parse(&["--battery-type", "nimh"]).is_err());
        let cli = parse(&[
            "--battery-type",
            "accumulators",
            "--nightmode-enabled",
            "false",
        ]);
        let Ok(Command::Admin(AdminCommand::SetAdvancedConfig(args))) = cli.map(|c| c.command)
        else {
            panic!("did not parse");
        };
        assert_eq!(args.battery_type, Some(BatteryType::Accumulators));
        assert_eq!(args.nightmode_enabled, Some(false));
        assert_eq!(args.auto_lock_timeout, None);
    }
}
