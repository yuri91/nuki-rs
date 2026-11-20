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

use std::time::Duration;

use clap::{Parser, Subcommand};
use nuki_smart_lock::message::{
    AdvancedSettings, AdvertisingMode, AuthorizationSettings, BatteryType, ButtonAction,
    ConfigSettings, DstMode, FobAction, NAME_LEN,
};

use crate::profile::parse_name;

/// Control a Nuki Smart Lock over Bluetooth
#[derive(Parser)]
#[command(version)]
pub struct Cli {
    /// The name of the lock: required when pairing, to give it one, and
    /// optional afterwards if only one lock is paired
    #[arg(short, long, global = true, value_parser = parse_name)]
    pub name: Option<String>,
    /// The security PIN of the lock, for the commands that change its
    /// settings. Not needed once saved with the 'pin' command
    #[arg(long, global = true, value_parser = parse_pin)]
    pub pin: Option<u16>,
    /// How long to try to find the lock and connect to it before giving up,
    /// in seconds
    #[arg(long, global = true, value_name = "SECONDS", default_value = "60", value_parser = parse_seconds)]
    pub timeout: Duration,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Pair with a Smart Lock and save the authorization under a name
    ///
    /// Put the lock in pairing mode first, by holding its button for 5 seconds.
    Pair {
        /// The Nuki ID of the lock: the 8 hexadecimal digits it advertises after "Nuki_"
        #[arg(value_parser = parse_lock_id)]
        lock_id: String,
        /// The name under which the lock lists this program among its users
        /// [default: the name of this host]
        #[arg(long, value_name = "NAME", value_parser = parse_lock_name)]
        app_name: Option<String>,
        /// Pair as a bridge, not as an app
        #[arg(long)]
        bridge: bool,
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
pub enum LockCommand {
    /// Print the state of a lock
    Status,
    /// Have the system remember a lock, so that connecting to it needs no scan
    ///
    /// This marks it as a trusted device in BlueZ, like 'bluetoothctl trust'.
    /// Pairing does it already: this is for when the system forgot the lock.
    Trust,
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

/// Sets the fields of `$settings` for which `$args` has a value.
macro_rules! apply {
    ($args:ident to $settings:ident: $($field:ident),* $(,)?) => {
        $(if let Some(value) = $args.$field {
            $settings.$field = value;
        })*
    };
}

/// The commands that need the security PIN of a paired lock.
#[derive(Subcommand)]
pub enum AdminCommand {
    /// Restart the lock
    Reboot,
    /// List the users of a lock: the apps, bridges, fobs and keypads paired with it
    Users,
    /// Change a user of a lock
    ///
    /// Settings that are not given keep their value.
    SetUser {
        /// The id of the user, from the 'users' command
        id: u32,
        #[command(flatten)]
        args: UserArgs,
    },
    /// Remove a user of a lock for good: that device must pair again to use the lock
    RemoveUser {
        /// The id of the user, from the 'users' command
        id: u32,
        /// Remove even the user this program itself acts as
        #[arg(long)]
        myself: bool,
    },
    /// Print the activity log of a lock: what it did and who asked
    Log {
        /// How many entries to print, the most recent ones
        #[arg(long, value_name = "N", default_value = "20")]
        count: u16,
    },
    /// Turn the activity log of a lock on or off
    Logging {
        /// Whether the lock keeps a log
        #[arg(value_name = "BOOL", action = clap::ArgAction::Set)]
        enabled: bool,
    },
    /// Change the configuration of a lock, and print the result
    ///
    /// Settings that are not given keep their value.
    SetConfig(ConfigArgs),
    /// Change the advanced configuration of a lock, and print the result
    ///
    /// Settings that are not given keep their value.
    SetAdvancedConfig(AdvancedArgs),
}

/// The settings of a user that can be changed, named like the fields they set.
#[derive(clap::Args, Default, PartialEq)]
pub struct UserArgs {
    /// The name of the user, at most 32 bytes
    #[arg(id = "user_name", long = "user-name", value_name = "NAME", value_parser = parse_lock_name)]
    pub name: Option<String>,
    /// Whether the user can use the lock
    #[arg(long, value_name = "BOOL")]
    pub enabled: Option<bool>,
    /// Whether the user can use the lock through a bridge
    #[arg(long, value_name = "BOOL")]
    pub remote_allowed: Option<bool>,
}

impl UserArgs {
    pub fn apply(self, settings: &mut AuthorizationSettings) {
        apply!(self to settings: name, enabled, remote_allowed);
    }
}

/// The settings that can be changed, named like the fields they set.
#[derive(clap::Args, Default, PartialEq)]
pub struct ConfigArgs {
    /// The name of the lock as the Nuki app shows it, at most 32 bytes
    // Not to be confused with the global --name, which picks the profile.
    #[arg(id = "lock_name", long = "lock-name", value_name = "NAME", value_parser = parse_lock_name)]
    pub name: Option<String>,
    /// The latitude of the lock's position
    #[arg(long, value_name = "DEGREES", allow_negative_numbers = true)]
    pub latitude: Option<f32>,
    /// The longitude of the lock's position
    #[arg(long, value_name = "DEGREES", allow_negative_numbers = true)]
    pub longitude: Option<f32>,
    /// Whether unlocking also pulls the latch
    #[arg(long, value_name = "BOOL")]
    pub auto_unlatch: Option<bool>,
    /// Whether the button can put the lock in pairing mode
    #[arg(long, value_name = "BOOL")]
    pub pairing_enabled: Option<bool>,
    /// Whether the button works
    #[arg(long, value_name = "BOOL")]
    pub button_enabled: Option<bool>,
    /// Whether the LED flashes while the door is unlocked
    #[arg(long, value_name = "BOOL")]
    pub led_enabled: Option<bool>,
    /// The brightness of the LED, from 0 (off) to 5
    #[arg(long, value_name = "LEVEL", value_parser = clap::value_parser!(u8).range(0..=5))]
    pub led_brightness: Option<u8>,
    /// The offset of the lock's time from UTC, in minutes
    #[arg(long, value_name = "MINUTES", allow_negative_numbers = true)]
    pub timezone_offset: Option<i16>,
    /// Daylight saving time: disabled or european
    #[arg(long, value_name = "MODE", value_parser = parse_dst_mode)]
    pub dst_mode: Option<DstMode>,
    /// What one press of a Nuki Fob does
    #[arg(long, value_name = "ACTION", value_parser = parse_fob_action)]
    pub fob_action_1: Option<FobAction>,
    /// What two presses of a Nuki Fob do
    #[arg(long, value_name = "ACTION", value_parser = parse_fob_action)]
    pub fob_action_2: Option<FobAction>,
    /// What three presses of a Nuki Fob do
    #[arg(long, value_name = "ACTION", value_parser = parse_fob_action)]
    pub fob_action_3: Option<FobAction>,
    /// Whether locking turns the key only once
    #[arg(long, value_name = "BOOL")]
    pub single_lock: Option<bool>,
    /// How often the lock advertises itself: automatic, normal, slow or slowest
    #[arg(long, value_name = "MODE", value_parser = parse_advertising_mode)]
    pub advertising_mode: Option<AdvertisingMode>,
    /// The timezone, as an id from the list in the Bluetooth API specification
    #[arg(long, value_name = "ID")]
    pub timezone_id: Option<u16>,
}

impl ConfigArgs {
    pub fn apply(self, settings: &mut ConfigSettings) {
        apply!(self to settings:
            name,
            latitude,
            longitude,
            auto_unlatch,
            pairing_enabled,
            button_enabled,
            led_enabled,
            led_brightness,
            timezone_offset,
            dst_mode,
            fob_action_1,
            fob_action_2,
            fob_action_3,
            single_lock,
            advertising_mode,
            timezone_id,
        );
    }
}

/// The advanced settings that can be changed, named like the fields they set.
#[derive(clap::Args, Default, PartialEq)]
pub struct AdvancedArgs {
    /// How long lock 'n' go leaves the door unlocked, in seconds
    #[arg(long, value_name = "SECONDS")]
    pub lock_n_go_timeout: Option<u8>,
    /// What one press of the button does
    #[arg(long, value_name = "ACTION", value_parser = parse_button_action)]
    pub single_button_press_action: Option<ButtonAction>,
    /// What two presses of the button do
    #[arg(long, value_name = "ACTION", value_parser = parse_button_action)]
    pub double_button_press_action: Option<ButtonAction>,
    /// Whether the cylinder can be turned from outside without the lock noticing
    #[arg(long, value_name = "BOOL")]
    pub detached_cylinder: Option<bool>,
    /// The kind of batteries in the lock: alkali, accumulators or lithium
    #[arg(long, value_name = "TYPE", value_parser = parse_battery_type)]
    pub battery_type: Option<BatteryType>,
    /// Whether the lock guesses the battery type by itself
    #[arg(long, value_name = "BOOL")]
    pub automatic_battery_type_detection: Option<bool>,
    /// How long the latch is held when unlatching, in seconds
    #[arg(long, value_name = "SECONDS")]
    pub unlatch_duration: Option<u8>,
    /// Whether the lock locks itself some time after being unlocked
    #[arg(long, value_name = "BOOL")]
    pub auto_lock_enabled: Option<bool>,
    /// How long after being unlocked the lock locks itself, in seconds
    #[arg(long, value_name = "SECONDS")]
    pub auto_lock_timeout: Option<u16>,
    /// Whether auto unlock is turned off
    #[arg(long, value_name = "BOOL")]
    pub auto_unlock_disabled: Option<bool>,
    /// Whether night mode is on
    #[arg(long, value_name = "BOOL")]
    pub nightmode_enabled: Option<bool>,
    /// When night mode starts
    #[arg(long, value_name = "HH:MM", value_parser = parse_time)]
    pub nightmode_start_time: Option<[u8; 2]>,
    /// When night mode ends
    #[arg(long, value_name = "HH:MM", value_parser = parse_time)]
    pub nightmode_end_time: Option<[u8; 2]>,
    /// Whether auto lock is on during night mode
    #[arg(long, value_name = "BOOL")]
    pub nightmode_auto_lock_enabled: Option<bool>,
    /// Whether auto unlock is off during night mode
    #[arg(long, value_name = "BOOL")]
    pub nightmode_auto_unlock_disabled: Option<bool>,
    /// Whether the door is locked when night mode starts
    #[arg(long, value_name = "BOOL")]
    pub nightmode_immediate_lock_on_start: Option<bool>,
}

impl AdvancedArgs {
    pub fn apply(self, settings: &mut AdvancedSettings) {
        apply!(self to settings:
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

pub fn parse_lock_id(id: &str) -> Result<String, String> {
    if id.len() != 8 || !id.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("expected 8 hexadecimal digits, like 2E5F0EFC".into());
    }
    Ok(id.to_ascii_uppercase())
}

pub fn parse_lock_name(name: &str) -> Result<String, String> {
    if name.is_empty() || name.len() > NAME_LEN {
        return Err(format!("expected 1 to {NAME_LEN} bytes"));
    }
    Ok(name.to_owned())
}

pub fn parse_dst_mode(s: &str) -> Result<DstMode, String> {
    match s {
        "disabled" => Ok(DstMode::Disabled),
        "european" => Ok(DstMode::European),
        _ => Err("expected disabled or european".into()),
    }
}

pub fn parse_fob_action(s: &str) -> Result<FobAction, String> {
    match s {
        "no-action" => Ok(FobAction::NoAction),
        "unlock" => Ok(FobAction::Unlock),
        "lock" => Ok(FobAction::Lock),
        "lock-n-go" => Ok(FobAction::LockNGo),
        "intelligent" => Ok(FobAction::Intelligent),
        _ => Err("expected no-action, unlock, lock, lock-n-go or intelligent".into()),
    }
}

pub fn parse_advertising_mode(s: &str) -> Result<AdvertisingMode, String> {
    match s {
        "automatic" => Ok(AdvertisingMode::Automatic),
        "normal" => Ok(AdvertisingMode::Normal),
        "slow" => Ok(AdvertisingMode::Slow),
        "slowest" => Ok(AdvertisingMode::Slowest),
        _ => Err("expected automatic, normal, slow or slowest".into()),
    }
}

pub fn parse_battery_type(s: &str) -> Result<BatteryType, String> {
    match s {
        "alkali" => Ok(BatteryType::Alkali),
        "accumulators" => Ok(BatteryType::Accumulators),
        "lithium" => Ok(BatteryType::Lithium),
        _ => Err("expected alkali, accumulators or lithium".into()),
    }
}

pub fn parse_button_action(s: &str) -> Result<ButtonAction, String> {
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
pub fn parse_time(s: &str) -> Result<[u8; 2], String> {
    let parse = |part: &str, max: u8| {
        let digits = part.len() == 2 && part.chars().all(|c| c.is_ascii_digit());
        part.parse().ok().filter(|&n| digits && n <= max)
    };
    s.split_once(':')
        .and_then(|(hour, minute)| Some([parse(hour, 23)?, parse(minute, 59)?]))
        .ok_or_else(|| "expected a time like 22:30".into())
}

pub fn parse_seconds(seconds: &str) -> Result<Duration, String> {
    let seconds: u64 = seconds
        .parse()
        .map_err(|_| "expected a number of seconds")?;
    Ok(Duration::from_secs(seconds))
}

pub fn parse_pin(pin: &str) -> Result<u16, String> {
    if pin.len() != 4 || !pin.chars().all(|c| c.is_ascii_digit()) {
        return Err("expected 4 digits".into());
    }
    Ok(pin.parse().expect("4 digits fit"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_ids() {
        assert_eq!(parse_lock_id("2e5f0efc").unwrap(), "2E5F0EFC");
        for bad in ["", "2E5F0EF", "2E5F0EFC0", "Nuki_2E5", "2E5F0EFG"] {
            assert!(parse_lock_id(bad).is_err(), "{bad:?}");
        }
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

    #[test]
    fn config_args() {
        let parse = |args: &[&str]| {
            let cli = Cli::try_parse_from([&["nuki-smart-lock", "set-config"], args].concat());
            match cli.map(|c| c.command) {
                Ok(Command::Admin(AdminCommand::SetConfig(args))) => Some(args),
                _ => None,
            }
        };
        assert!(
            parse(&[]).unwrap() == ConfigArgs::default(),
            "nothing to change"
        );
        for bad in [
            &["--led-brightness", "6"][..],
            &["--lock-name", ""],
            &["--lock-name", &"x".repeat(33)],
            &["--dst-mode", "american"],
        ] {
            assert!(parse(bad).is_none(), "{bad:?}");
        }
        let args = parse(&[
            "--lock-name",
            "Back door",
            "--longitude",
            "-10.5",
            "--timezone-offset",
            "-60",
            "--led-enabled",
            "false",
        ])
        .unwrap();
        assert_eq!(args.name.as_deref(), Some("Back door"));
        assert_eq!(args.longitude, Some(-10.5));
        assert_eq!(args.timezone_offset, Some(-60));
        assert_eq!(args.led_enabled, Some(false));
        assert_eq!(args.latitude, None);

        // The name of the lock and the name of the profile are different things.
        let cli = Cli::try_parse_from(["nuki-smart-lock", "set-config", "--lock-name", "Back"]);
        assert_eq!(cli.ok().unwrap().name, None);
        let cli = Cli::try_parse_from([
            "nuki-smart-lock",
            "set-config",
            "--lock-name",
            "Back",
            "--name",
            "main",
        ])
        .ok()
        .unwrap();
        assert_eq!(cli.name.as_deref(), Some("main"));
        let Command::Admin(AdminCommand::SetConfig(args)) = cli.command else {
            panic!("did not parse");
        };
        assert_eq!(args.name.as_deref(), Some("Back"));
    }

    #[test]
    fn user_args() {
        let cli = Cli::try_parse_from([
            "nuki-smart-lock",
            "set-user",
            "3431788",
            "--user-name",
            "Jane",
            "--enabled",
            "false",
        ])
        .ok()
        .unwrap();
        assert_eq!(cli.name, None);
        let Command::Admin(AdminCommand::SetUser { id, args }) = cli.command else {
            panic!("did not parse");
        };
        assert_eq!(id, 3431788);
        assert_eq!(args.name.as_deref(), Some("Jane"));
        assert_eq!(args.enabled, Some(false));
        assert_eq!(args.remote_allowed, None);
        assert!(Cli::try_parse_from(["nuki-smart-lock", "remove-user"]).is_err());
    }

    #[test]
    fn timeout_option() {
        let parse = |args: &[&str]| {
            Cli::try_parse_from([&["nuki-smart-lock"], args].concat()).map(|c| c.timeout)
        };
        assert_eq!(parse(&["status"]).ok(), Some(Duration::from_secs(60)));
        let timeout = parse(&["status", "--timeout", "5"]).ok();
        assert_eq!(timeout, Some(Duration::from_secs(5)));
        assert!(parse(&["status", "--timeout", "soon"]).is_err());
    }
}
