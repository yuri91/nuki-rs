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

mod cli;
mod profile;

use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::error::ErrorKind;
use clap::{CommandFactory, Parser};
use nuki_smart_lock::Nuki;
use nuki_smart_lock::message::{
    AuthorizationEntry, IdType, LockActionKind, LogEntry, LogEntryCount,
};

use crate::cli::{AdminCommand, AdvancedArgs, Cli, Command, ConfigArgs, LockCommand, UserArgs};
use crate::profile::{
    Profile, load_profile, profile_names, profile_path, resolve_name, save_profile, update_profile,
};

/// Disconnects without hiding the result of the operation that came before.
async fn disconnect(nuki: Nuki) {
    if let Err(err) = nuki.disconnect().await {
        log::warn!("Failed to disconnect: {err}");
    }
}

/// The name of this host, by which to tell apart the machines paired with a
/// lock, or a fixed name where there is no telling.
fn host_name() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "rustynuke".to_owned())
}

/// Carries out a command on a connected lock.
async fn run(nuki: &mut Nuki, command: LockCommand) -> Result<()> {
    match command {
        LockCommand::Status => println!("{:#?}", nuki.read_keyturner_states().await?),
        LockCommand::Trust => nuki.trust().await?,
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

fn find_user(users: &[AuthorizationEntry], id: u32) -> Result<&AuthorizationEntry> {
    users
        .iter()
        .find(|user| user.auth_id == id)
        .with_context(|| format!("the lock has no user with id {id}"))
}

/// One line per user, in columns.
fn format_users(users: &[AuthorizationEntry]) -> String {
    let mut rows = vec![
        [
            "ID",
            "TYPE",
            "NAME",
            "ENABLED",
            "REMOTE",
            "CREATED",
            "LAST ACTIVE",
            "LOCKS",
            "LIMIT",
        ]
        .map(String::from),
    ];
    for user in users {
        let limit = match &user.time_limit {
            None => "-".to_owned(),
            Some(limit) => format!(
                "{} to {}, {:02}:{:02}-{:02}:{:02}, days {:#04x}",
                limit.allowed_from,
                limit.allowed_until,
                limit.allowed_from_time[0],
                limit.allowed_from_time[1],
                limit.allowed_until_time[0],
                limit.allowed_until_time[1],
                limit.allowed_weekdays,
            ),
        };
        let yes_no = |flag| if flag { "yes" } else { "no" }.to_owned();
        rows.push([
            user.auth_id.to_string(),
            format!("{:?}", user.id_type),
            user.name.clone(),
            yes_no(user.enabled),
            yes_no(user.remote_allowed),
            user.date_created.to_string(),
            user.date_last_active.to_string(),
            user.lock_count.to_string(),
            limit,
        ]);
    }
    format_table(&rows)
}

/// Lays out rows of cells in columns as wide as their widest cell.
fn format_table<const N: usize>(rows: &[[String; N]]) -> String {
    let width = |col: usize| rows.iter().map(|row| row[col].chars().count()).max();
    let widths: Vec<usize> = (0..N).filter_map(width).collect();
    let mut out = String::new();
    for row in rows {
        let line: Vec<String> = row
            .iter()
            .zip(&widths)
            .map(|(cell, &width)| format!("{cell:width$}"))
            .collect();
        out.push_str(line.join("  ").trim_end());
        out.push('\n');
    }
    out
}

/// One line per log entry, in columns.
fn format_log(entries: &[LogEntry]) -> String {
    let mut rows = vec![["INDEX", "TIME", "USER", "EVENT"].map(String::from)];
    for entry in entries {
        rows.push([
            entry.index.to_string(),
            entry.timestamp.to_string(),
            entry.name.clone(),
            entry.description(),
        ]);
    }
    format_table(&rows)
}

/// What the lock logs and how much of it there is, on one line.
fn format_log_summary(summary: &LogEntryCount) -> String {
    let on_off = |flag: bool| if flag { "on" } else { "off" };
    let mut line = format!(
        "logging {}, {} entries",
        on_off(summary.logging_enabled),
        summary.count
    );
    if let Some(enabled) = summary.door_sensor_enabled {
        line += &format!(", door sensor {}", on_off(enabled != 0));
    }
    if let Some(enabled) = summary.door_sensor_logging_enabled {
        line += &format!(", door sensor logging {}", on_off(enabled != 0));
    }
    if !summary.extra.is_empty() {
        line += &format!(", extra {:02x?}", summary.extra);
    }
    line
}

fn print_users(users: &[AuthorizationEntry]) {
    print!("{}", format_users(users));
}

/// Carries out a command that needs the security PIN on a connected lock.
async fn run_admin(nuki: &mut Nuki, pin: u16, command: AdminCommand) -> Result<()> {
    match command {
        AdminCommand::Reboot => nuki.reboot(pin).await?,
        AdminCommand::Users => print_users(&nuki.read_authorizations(pin).await?),
        AdminCommand::SetUser { id, args } => {
            let users = nuki.read_authorizations(pin).await?;
            let mut settings = find_user(&users, id)?.settings();
            args.apply(&mut settings);
            nuki.update_authorization(pin, settings).await?;
            print_users(&nuki.read_authorizations(pin).await?);
        }
        AdminCommand::RemoveUser { id, myself } => {
            if id == nuki.get_auth().auth_id && !myself {
                bail!(
                    "user {id} is the one this program acts as: removing it makes the saved \
                     authorization useless. Pass --myself to do it anyway"
                );
            }
            let users = nuki.read_authorizations(pin).await?;
            find_user(&users, id)?;
            nuki.remove_authorization(pin, id).await?;
        }
        AdminCommand::Log { count } => {
            let (summary, mut entries) = nuki.read_log(pin, count).await?;
            entries.reverse();
            if let Some(summary) = summary {
                println!("{}", format_log_summary(&summary));
            }
            print!("{}", format_log(&entries));
        }
        AdminCommand::Logging { enabled } => nuki.enable_logging(pin, enabled).await?,
        AdminCommand::SetConfig(args) => {
            let mut settings = nuki.read_config().await?.settings();
            args.apply(&mut settings);
            nuki.set_config(pin, settings).await?;
            println!("{:#?}", nuki.read_config().await?);
        }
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
async fn with_lock<T>(
    profile: &Profile,
    timeout: Duration,
    f: impl AsyncFnOnce(&mut Nuki) -> Result<T>,
) -> Result<T> {
    let auth = profile.auth.clone();
    let mut nuki = Nuki::with_auth(profile.address, auth, timeout).await?;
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
        Command::Pair {
            lock_id,
            app_name,
            bridge,
        } => {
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
            let app_name = app_name.unwrap_or_else(host_name);
            let id_type = if bridge { IdType::Bridge } else { IdType::App };
            let nuki = Nuki::pair(&lock_id, &app_name, id_type, cli.timeout).await?;
            // So that the system remembers the lock and later connections
            // need no scan. Pairing is what matters, so failing is no error.
            if let Err(err) = nuki.trust().await {
                log::warn!("{err}; connecting will take a scan when the system forgets it");
            }
            let profile = Profile {
                lock_id,
                address: nuki.address(),
                auth: nuki.get_auth(),
                bridge,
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
            let nothing_to_change = match &command {
                Command::Admin(AdminCommand::SetConfig(args)) => *args == ConfigArgs::default(),
                Command::Admin(AdminCommand::SetAdvancedConfig(args)) => {
                    *args == AdvancedArgs::default()
                }
                Command::Admin(AdminCommand::SetUser { args, .. }) => *args == UserArgs::default(),
                _ => false,
            };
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
                    with_lock(&profile, cli.timeout, async |nuki| {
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
                    with_lock(&profile, cli.timeout, async |nuki| run(nuki, command).await).await
                }
                Command::Admin(
                    AdminCommand::SetConfig(_)
                    | AdminCommand::SetAdvancedConfig(_)
                    | AdminCommand::SetUser { .. },
                ) if nothing_to_change => Cli::command()
                    .error(
                        ErrorKind::MissingRequiredArgument,
                        "give at least one setting to change, see --help",
                    )
                    .exit(),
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
                    with_lock(&profile, cli.timeout, async |nuki| {
                        run_admin(nuki, pin, command).await
                    })
                    .await
                }
            }
        }
    }
}
