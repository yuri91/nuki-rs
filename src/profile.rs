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
use nuki_smart_lock::{Address, AuthState};
use serde::{Deserialize, Serialize};

/// What is saved about a paired lock.
#[derive(Serialize, Deserialize)]
pub struct Profile {
    pub lock_id: String,
    /// The Bluetooth address of the lock, by which it is found.
    pub address: Address,
    pub auth: AuthState,
    /// Whether the lock was paired as a bridge, not as an app.
    #[serde(default)]
    pub bridge: bool,
    /// The security PIN, if the user chose to save it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<u16>,
}

/// Names become file names, so only a safe set of characters is allowed.
pub fn parse_name(name: &str) -> Result<String, String> {
    let valid = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    if name.is_empty() || !name.chars().all(valid) {
        return Err("use only letters, digits, '-' and '_'".into());
    }
    Ok(name.to_owned())
}

/// `$XDG_DATA_HOME/nuki-smart-lock`, or the platform's equivalent.
pub fn profile_dir() -> Result<PathBuf> {
    let dir = dirs::data_dir().context("cannot determine the user's data directory")?;
    Ok(dir.join(env!("CARGO_PKG_NAME")))
}

pub fn profile_path(name: &str) -> Result<PathBuf> {
    Ok(profile_dir()?.join(format!("{name}.json")))
}

/// The names of the paired locks, sorted. Files that `pair` could not have
/// written are not profiles and are skipped.
pub fn profile_names() -> Result<Vec<String>> {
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
pub fn resolve_name(requested: Option<String>, paired: &[String]) -> Result<String> {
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

pub fn load_profile(name: &str) -> Result<Profile> {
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
pub fn create_private(path: &Path) -> std::io::Result<fs::File> {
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
pub fn save_profile(name: &str, profile: &Profile) -> Result<PathBuf> {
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
pub fn update_profile(name: &str, profile: &Profile) -> Result<()> {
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
    fn profile_pin_is_optional() {
        let json = r#"{
            "lock_id": "2E5F0EFC",
            "address": "54:D2:72:5F:0E:FC",
            "auth": {"pubkey": [], "privkey": [], "nuki_pubkey": [], "auth_id": 1}
        }"#
        .replace("[]", &format!("{:?}", [0u8; 32]));
        let mut profile: Profile = serde_json::from_str(&json).unwrap();
        assert_eq!(profile.pin, None);
        assert_eq!(profile.address.to_string(), "54:D2:72:5F:0E:FC");
        assert!(!serde_json::to_string(&profile).unwrap().contains("pin"));
        profile.pin = Some(42);
        let json = serde_json::to_string(&profile).unwrap();
        assert_eq!(
            serde_json::from_str::<Profile>(&json).unwrap().pin,
            Some(42)
        );
    }
}
