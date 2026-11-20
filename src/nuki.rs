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

use crate::command::CommandId;
use crate::crypto;
use crate::error::{Error, Result};
use crate::message;
use btleplug::api::Characteristic;
use btleplug::api::{Central, CentralEvent, Manager as _, Peripheral as _, ScanFilter, WriteType};
use btleplug::platform::{Adapter, Manager, Peripheral};
use futures_util::stream::{Stream, StreamExt};
use serde::{Deserialize, Serialize};
use std::pin::Pin;
use std::time::Duration;
use tokio::time::Instant;
use uuid::{Uuid, uuid};

type NotificationStream = Pin<Box<dyn Stream<Item = btleplug::api::ValueNotification> + Send>>;

const KEYTURNER_PAIRING_GDIO: Uuid = uuid!("a92ee101-5501-11e4-916c-0800200c9a66");
const KEYTURNER_USDIO: Uuid = uuid!("a92ee202-5501-11e4-916c-0800200c9a66");

const APP_ID: u32 = 0xc0febabeu32;

struct NukiInner {
    p: Peripheral,
    stream: NotificationStream,
    keyturner_pairing: Characteristic,
    keyturner: Characteristic,
}
struct NukiUnpaired {
    inner: NukiInner,
}
/// The Bluetooth address of a lock.
pub type Address = btleplug::api::BDAddr;

#[derive(Clone, Serialize, Deserialize)]
pub struct AuthState {
    pub pubkey: crypto::PublicKey,
    pub privkey: crypto::SecretKey,
    pub nuki_pubkey: crypto::PublicKey,
    pub auth_id: u32,
}
pub struct Nuki {
    auth: AuthState,
    shared_key: crypto::Key,
    inner: NukiInner,
}

impl NukiInner {
    async fn new(target: Target, timeout: Duration) -> Result<NukiInner> {
        let manager = Manager::new().await?;

        // get the first bluetooth adapter
        let adapters = manager.adapters().await?;
        let central = adapters.into_iter().next().ok_or(Error::NoAdapter)?;

        let deadline = Instant::now() + timeout;
        // Connecting needs the system to know the lock, not a scan: that is
        // only how it gets to know it.
        let p = match find_known(&central, &target).await? {
            Some(p) => p,
            None => scan(&central, &target, deadline).await?,
        };
        connect(&p, deadline).await?;
        log::info!("Connected");
        match Self::set_up(&p).await {
            Ok((stream, keyturner_pairing, keyturner)) => Ok(NukiInner {
                p,
                stream,
                keyturner_pairing,
                keyturner,
            }),
            Err(err) => {
                disconnect(&p).await;
                Err(err)
            }
        }
    }
    /// Finds the characteristics used to talk to the lock and subscribes to them.
    async fn set_up(
        p: &Peripheral,
    ) -> Result<(NotificationStream, Characteristic, Characteristic)> {
        p.discover_services().await?;
        log::debug!("Negotiated MTU: {}", p.mtu());

        let chars = p.characteristics();
        let keyturner_pairing = chars
            .iter()
            .find(|c| c.uuid == KEYTURNER_PAIRING_GDIO)
            .ok_or(Error::MissingCharacteristic("Keyturner Pairing GDIO"))?
            .clone();
        p.subscribe(&keyturner_pairing).await?;
        let keyturner = chars
            .iter()
            .find(|c| c.uuid == KEYTURNER_USDIO)
            .ok_or(Error::MissingCharacteristic("Keyturner USDIO"))?
            .clone();
        p.subscribe(&keyturner).await?;
        let stream = p.notifications().await?;
        Ok((stream, keyturner_pairing, keyturner))
    }
    /// Receives one message on a characteristic. The lock may split it over
    /// several indications, so they are collected until `is_complete`.
    async fn receive_message(
        &mut self,
        uuid: Uuid,
        is_complete: fn(&[u8]) -> Result<bool>,
    ) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        while let Some(n) = self.stream.next().await {
            if n.uuid != uuid {
                log::warn!("Ignored data on unexpected characteristic {}", n.uuid);
                continue;
            }
            log::trace!("Received: {:02x?}", n.value);
            buf.extend_from_slice(&n.value);
            if is_complete(&buf)? {
                return Ok(buf);
            }
            log::debug!(
                "Message incomplete after {} bytes, waiting for more",
                buf.len()
            );
        }
        Err(Error::Disconnected)
    }
}
impl NukiUnpaired {
    async fn send<REP: message::Decode, REQ: message::Encode>(&mut self, r: &REQ) -> Result<REP> {
        log::debug!("-> {r:?}");
        let buf = message::encode(r);
        log::trace!("Sending: {buf:02x?}");
        self.inner
            .p
            .write(&self.inner.keyturner_pairing, &buf, WriteType::WithResponse)
            .await?;
        let data = self
            .inner
            .receive_message(self.inner.keyturner_pairing.uuid, message::plain_complete)
            .await?;
        let reply = message::decode(&data)?;
        log::debug!("<- {reply:?}");
        Ok(reply)
    }

    async fn new(lock_id: &str, timeout: Duration) -> Result<NukiUnpaired> {
        let inner = NukiInner::new(Target::Name(format!("Nuki_{lock_id}")), timeout).await?;
        Ok(NukiUnpaired { inner })
    }

    async fn pair(
        &mut self,
        name: &str,
        id_type: message::IdType,
    ) -> Result<(AuthState, crypto::Key)> {
        log::info!("Pairing as '{name}' ({id_type:?})");
        let (pubkey, privkey) = crypto::gen_keypair();

        let req = message::RequestData {
            command: CommandId::PublicKey,
        };
        let reply: message::PublicKey = self.send(&req).await?;

        let nuki_pubkey = reply.key;
        let shared_key = crypto::get_shared_key(&privkey, &nuki_pubkey)?;

        let req = message::PublicKey { key: pubkey };
        let resp: message::Challenge = self.send(&req).await?;

        let nonce_nuki = resp.nonce;
        let authenticator = crypto::h1(
            [&pubkey[..], &nuki_pubkey[..], &nonce_nuki[..]],
            &shared_key,
        );

        let req = message::AuthorizationAuthenticator { authenticator };
        let resp: message::Challenge = self.send(&req).await?;

        let id_type = id_type as u8;
        let app_id = APP_ID;
        let app_id_bytes = app_id.to_le_bytes();
        let name_bytes = message::name_bytes(name);
        let nonce = crypto::gen_key();
        let nonce_nuki2 = resp.nonce;
        let authenticator = crypto::h1(
            [
                &[id_type],
                &app_id_bytes[..],
                &name_bytes[..],
                &nonce[..],
                &nonce_nuki2[..],
            ],
            &shared_key,
        );

        let req = message::AuthorizationData {
            authenticator,
            id_type,
            app_id,
            name: name_bytes,
            nonce,
        };
        let resp: message::AuthorizationId = self.send(&req).await?;

        let auth_id = resp.auth_id;
        let nonce_nuki3 = resp.nonce;
        let auth_id_bytes = auth_id.to_le_bytes();
        crypto::verify_h1(
            [
                &auth_id_bytes[..],
                &resp.uuid[..],
                &nonce_nuki3[..],
                &nonce[..],
            ],
            &shared_key,
            &resp.authenticator,
        )?;

        let authenticator = crypto::h1([&auth_id_bytes[..], &nonce_nuki3[..]], &shared_key);

        let req = message::AuthorizationIdConfirmation {
            authenticator,
            auth_id,
        };
        let resp: message::Status = self.send(&req).await?;

        if resp.status != message::StatusKind::Complete {
            return Err(Error::UnexpectedStatus(resp.status));
        }
        log::info!("Paired with authorization id {auth_id}");
        let auth = AuthState {
            pubkey,
            privkey,
            nuki_pubkey,
            auth_id,
        };
        Ok((auth, shared_key))
    }
}

impl Nuki {
    /// Pairs with the Smart Lock with the given Nuki ID (the 8 hexadecimal
    /// digits it advertises after `Nuki_`), which must be in pairing mode.
    /// The lock lists the new authorization under `name`, of which it keeps
    /// 32 bytes, as a client of the kind `id_type`: an app, unless it is to
    /// stand in for a bridge. Finding the lock and connecting to it must take
    /// no longer than `timeout`.
    pub async fn pair(
        lock_id: &str,
        name: &str,
        id_type: message::IdType,
        timeout: Duration,
    ) -> Result<Nuki> {
        let mut unpaired = NukiUnpaired::new(lock_id, timeout).await?;
        match unpaired.pair(name, id_type).await {
            Ok((auth, shared_key)) => Ok(Nuki {
                auth,
                shared_key,
                inner: unpaired.inner,
            }),
            Err(err) => {
                disconnect(&unpaired.inner.p).await;
                Err(err)
            }
        }
    }
    /// Connects to a Smart Lock paired earlier, with what [`Nuki::address`]
    /// and [`Nuki::get_auth`] gave then. Finding it and connecting to it must
    /// take no longer than `timeout`.
    pub async fn with_auth(address: Address, auth: AuthState, timeout: Duration) -> Result<Nuki> {
        let shared_key = crypto::get_shared_key(&auth.privkey, &auth.nuki_pubkey)?;
        let inner = NukiInner::new(Target::Address(address), timeout).await?;
        Ok(Nuki {
            auth,
            shared_key,
            inner,
        })
    }
    /// Closes the Bluetooth connection. Until then the Smart Lock stays
    /// connected, even after the program exits, and other clients are locked out.
    pub async fn disconnect(self) -> Result<()> {
        self.inner.p.disconnect().await?;
        log::info!("Disconnected");
        Ok(())
    }
    /// The Bluetooth address of the lock, by which to connect to it again.
    pub fn address(&self) -> Address {
        self.inner.p.address()
    }
    /// Marks the lock as trusted in the system's Bluetooth settings. BlueZ then
    /// keeps remembering it, so that later connections need no scan. Only
    /// BlueZ, on Linux, has this; elsewhere it fails with [`Error::Trust`].
    pub async fn trust(&self) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            let path = format!("/org/bluez/{}", self.inner.p.id());
            tokio::task::spawn_blocking(move || trust_device(&path))
                .await
                .map_err(|err| Error::Trust(err.to_string()))?
                .map_err(|err| Error::Trust(err.to_string()))?;
            log::info!("Marked the Smart Lock as trusted");
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        Err(Error::Trust(
            "only BlueZ, on Linux, has trusted devices".into(),
        ))
    }
    pub fn get_auth(&self) -> AuthState {
        self.auth.clone()
    }

    async fn receive<REP: message::Decode>(&mut self) -> Result<REP> {
        loop {
            let data = self
                .inner
                .receive_message(self.inner.keyturner.uuid, message::encrypted_complete)
                .await?;
            match message::decrypt(&data, self.auth.auth_id, &self.shared_key) {
                // The lock reports its state whenever it changes, whether or
                // not anyone asked: someone may turn the key while a reply to
                // something else is due.
                Err(Error::UnexpectedCommand(CommandId::KeyturnerStates)) => {
                    log::debug!("<- KeyturnerStates, not asked for: ignored");
                }
                reply => {
                    let reply = reply?;
                    log::debug!("<- {reply:?}");
                    return Ok(reply);
                }
            }
        }
    }
    async fn send<REP: message::Decode, REQ: message::Encode>(&mut self, r: &REQ) -> Result<REP> {
        log::debug!("-> {r:?}");
        let buf = message::encrypt(r, self.auth.auth_id, &self.shared_key);
        log::trace!("Sending: {buf:02x?}");
        self.inner
            .p
            .write(&self.inner.keyturner, &buf, WriteType::WithResponse)
            .await?;
        self.receive().await
    }
    pub async fn read_keyturner_states(&mut self) -> Result<message::KeyturnerStates> {
        let req = message::RequestData {
            command: CommandId::KeyturnerStates,
        };
        self.send(&req).await
    }
    /// Asks the lock for a nonce, which the next command has to carry.
    async fn challenge(&mut self) -> Result<[u8; 32]> {
        let req = message::RequestData {
            command: CommandId::Challenge,
        };
        let resp: message::Challenge = self.send(&req).await?;
        Ok(resp.nonce)
    }
    pub async fn read_battery_report(&mut self) -> Result<message::BatteryReport> {
        let req = message::RequestData {
            command: CommandId::BatteryReport,
        };
        self.send(&req).await
    }
    pub async fn read_config(&mut self) -> Result<message::Config> {
        let nonce = self.challenge().await?;
        self.send(&message::RequestConfig { nonce }).await
    }
    pub async fn read_advanced_config(&mut self) -> Result<message::AdvancedConfig> {
        let nonce = self.challenge().await?;
        self.send(&message::RequestAdvancedConfig { nonce }).await
    }
    /// Sends a command that the lock only acknowledges.
    async fn send_acknowledged<REQ: message::Encode>(&mut self, req: &REQ) -> Result<()> {
        // The lock may report its state first, if the command changed it:
        // `receive` skips that.
        match self.send(req).await? {
            message::Status {
                status: message::StatusKind::Complete,
            } => Ok(()),
            status => Err(Error::UnexpectedStatus(status.status)),
        }
    }
    /// Lists the authorizations: the apps, bridges, fobs and keypads paired
    /// with the lock. The first one is the authorization in use.
    pub async fn read_authorizations(
        &mut self,
        security_pin: u16,
    ) -> Result<Vec<message::AuthorizationEntry>> {
        let nonce = self.challenge().await?;
        let req = message::RequestAuthorizationEntries {
            offset: 0,
            count: u16::MAX,
            nonce,
            security_pin: message::SecurityPin(security_pin),
        };
        // The lock sends the entries one by one, then signals completion.
        let mut entries = Vec::new();
        let mut update = self.send(&req).await?;
        loop {
            match update {
                message::AuthorizationUpdate::Entry(entry) => entries.push(entry),
                message::AuthorizationUpdate::Count(_) => {}
                message::AuthorizationUpdate::Status(message::Status {
                    status: message::StatusKind::Complete,
                }) => return Ok(entries),
                message::AuthorizationUpdate::Status(status) => {
                    return Err(Error::UnexpectedStatus(status.status));
                }
            }
            update = self.receive().await?;
        }
    }
    /// Reads the `count` most recent entries of the activity log, newest
    /// first, and what the lock says about the log as a whole.
    pub async fn read_log(
        &mut self,
        security_pin: u16,
        count: u16,
    ) -> Result<(Option<message::LogEntryCount>, Vec<message::LogEntry>)> {
        let nonce = self.challenge().await?;
        let req = message::RequestLogEntries {
            start_index: 0,
            count,
            sort_order: message::SortOrder::Descending,
            total_count: true,
            nonce,
            security_pin: message::SecurityPin(security_pin),
        };
        // The lock sends the count, the entries one by one, then signals
        // completion.
        let mut summary = None;
        let mut entries = Vec::new();
        let mut update = self.send(&req).await?;
        loop {
            match update {
                message::LogUpdate::Entry(entry) => entries.push(entry),
                message::LogUpdate::Count(count) => summary = Some(count),
                message::LogUpdate::Status(message::Status {
                    status: message::StatusKind::Complete,
                }) => return Ok((summary, entries)),
                message::LogUpdate::Status(status) => {
                    return Err(Error::UnexpectedStatus(status.status));
                }
            }
            update = self.receive().await?;
        }
    }
    /// Turns the activity log on or off.
    pub async fn enable_logging(&mut self, security_pin: u16, enabled: bool) -> Result<()> {
        log::info!("Turning logging {}", if enabled { "on" } else { "off" });
        let nonce = self.challenge().await?;
        let req = message::EnableLogging {
            enabled,
            nonce,
            security_pin: message::SecurityPin(security_pin),
        };
        self.send_acknowledged(&req).await
    }
    /// Replaces the changeable part of an authorization. Start from the
    /// [`settings`](message::AuthorizationEntry::settings) of an entry from
    /// [`Nuki::read_authorizations`], as nothing can be left out.
    pub async fn update_authorization(
        &mut self,
        security_pin: u16,
        settings: message::AuthorizationSettings,
    ) -> Result<()> {
        log::info!("Changing authorization {}", settings.auth_id);
        let nonce = self.challenge().await?;
        let req = message::UpdateAuthorizationEntry {
            settings,
            nonce,
            security_pin: message::SecurityPin(security_pin),
        };
        self.send_acknowledged(&req).await
    }
    /// Removes an authorization for good: the device that has it must pair
    /// again to use the lock. This includes the authorization in use.
    pub async fn remove_authorization(&mut self, security_pin: u16, auth_id: u32) -> Result<()> {
        log::info!("Removing authorization {auth_id}");
        let nonce = self.challenge().await?;
        let req = message::RemoveAuthorizationEntry {
            auth_id,
            nonce,
            security_pin: message::SecurityPin(security_pin),
        };
        self.send_acknowledged(&req).await
    }
    /// Replaces the changeable part of the configuration. Start from the
    /// [`settings`](message::Config::settings) of [`Nuki::read_config`], as
    /// nothing can be left out.
    pub async fn set_config(
        &mut self,
        security_pin: u16,
        settings: message::ConfigSettings,
    ) -> Result<()> {
        log::info!("Changing the configuration");
        let nonce = self.challenge().await?;
        let req = message::SetConfig {
            settings,
            nonce,
            security_pin: message::SecurityPin(security_pin),
        };
        self.send_acknowledged(&req).await
    }
    /// Replaces the changeable part of the advanced configuration. Start from
    /// the settings in [`Nuki::read_advanced_config`], as nothing can be left out.
    pub async fn set_advanced_config(
        &mut self,
        security_pin: u16,
        settings: message::AdvancedSettings,
    ) -> Result<()> {
        log::info!("Changing the advanced configuration");
        let nonce = self.challenge().await?;
        let req = message::SetAdvancedConfig {
            settings,
            nonce,
            security_pin: message::SecurityPin(security_pin),
        };
        self.send_acknowledged(&req).await
    }
    /// Checks the security PIN, which the administrative commands need. A
    /// wrong one is reported as [`Error::Rejected`].
    pub async fn verify_security_pin(&mut self, security_pin: u16) -> Result<()> {
        let nonce = self.challenge().await?;
        let req = message::VerifySecurityPin {
            nonce,
            security_pin: message::SecurityPin(security_pin),
        };
        self.send_acknowledged(&req).await
    }
    pub async fn reboot(&mut self, security_pin: u16) -> Result<()> {
        log::info!("Requesting a reboot");
        let nonce = self.challenge().await?;
        let req = message::RequestReboot {
            nonce,
            security_pin: message::SecurityPin(security_pin),
        };
        self.send_acknowledged(&req).await
    }
    pub async fn lock_action(&mut self, action: message::LockActionKind) -> Result<()> {
        log::info!("Requesting lock action {action:?}");
        let nonce = self.challenge().await?;
        let req = message::LockAction {
            lock_action: action,
            app_id: APP_ID,
            flags: 0,
            name_suffix: None,
            nonce,
        };
        let mut status: message::Status = self.send(&req).await?;

        // After accepting the action the lock reports its state as it changes
        // (e.g. unlocking, then unlocked) and finally signals completion.
        while status.status == message::StatusKind::Accepted {
            match self.receive().await? {
                message::LockActionUpdate::States(states) => {
                    log::info!("Lock state: {:?}", states.lock_state);
                }
                message::LockActionUpdate::Status(s) => status = s,
            }
        }
        log::info!("Lock action {action:?} completed");
        Ok(())
    }
}

/// Sets the `Trusted` property of a device known to BlueZ, which btleplug
/// does not expose, through D-Bus.
#[cfg(target_os = "linux")]
fn trust_device(path: &str) -> std::result::Result<(), dbus::Error> {
    use dbus::blocking::stdintf::org_freedesktop_dbus::Properties;
    let connection = dbus::blocking::Connection::new_system()?;
    let device = connection.with_proxy("org.bluez", path, Duration::from_secs(5));
    device.set("org.bluez.Device1", "Trusted", true)
}

/// Disconnects after a failure, which is the error worth reporting.
async fn disconnect(p: &Peripheral) {
    if let Err(err) = p.disconnect().await {
        log::warn!("Failed to disconnect: {err}");
    }
}

/// What tells the lock apart from other devices.
enum Target {
    /// The name it advertises, which is all there is to go by when pairing.
    Name(String),
    /// Its address, known from then on.
    Address(Address),
}
impl Target {
    async fn matches(&self, p: &Peripheral) -> Result<bool> {
        match self {
            Target::Address(address) => Ok(p.address() == *address),
            Target::Name(expected) => {
                let name = p.properties().await?.and_then(|props| props.local_name);
                Ok(name.is_some_and(|name| name.eq_ignore_ascii_case(expected)))
            }
        }
    }
}

/// How long one attempt to connect gets. When it works it takes a few
/// seconds; when it does not, the system can sit on it for much longer.
const CONNECT_ATTEMPT: Duration = Duration::from_secs(10);
/// How long to wait before trying to connect again.
const CONNECT_PAUSE: Duration = Duration::from_secs(1);

/// Looks for the lock among the devices the system already knows.
async fn find_known(central: &Adapter, target: &Target) -> Result<Option<Peripheral>> {
    for p in central.peripherals().await? {
        if target.matches(&p).await? {
            return Ok(Some(p));
        }
    }
    Ok(None)
}

/// Scans until the lock shows up, which makes it known to the system.
async fn scan(central: &Adapter, target: &Target, deadline: Instant) -> Result<Peripheral> {
    let mut events = central.events().await?;
    log::info!("Scanning for the Smart Lock");
    central.start_scan(ScanFilter::default()).await?;
    let found = tokio::time::timeout_at(deadline, wait_for_nuki(central, &mut events, target))
        .await
        .unwrap_or(Err(Error::NotFound));
    if let Err(err) = central.stop_scan().await {
        log::warn!("Failed to stop scanning: {err}");
    }
    found
}

/// Connects to the lock, trying again until it works or time runs out: with
/// a weak signal an attempt can fail or stall.
async fn connect(p: &Peripheral, deadline: Instant) -> Result<()> {
    log::info!("Connecting to the Smart Lock at {}", p.address());
    for attempt in 1.. {
        let attempt_deadline = deadline.min(Instant::now() + CONNECT_ATTEMPT);
        match tokio::time::timeout_at(attempt_deadline, p.connect()).await {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(err)) => log::debug!("Attempt {attempt} to connect failed: {err}"),
            Err(_) => log::debug!("Attempt {attempt} to connect timed out"),
        }
        // Gives up on the attempt, which may still be pending in the system.
        if let Err(err) = p.disconnect().await {
            log::debug!("Could not cancel the attempt: {err}");
        }
        if Instant::now() + CONNECT_PAUSE >= deadline {
            break;
        }
        tokio::time::sleep(CONNECT_PAUSE).await;
    }
    Err(Error::ConnectTimeout)
}

type CentralStream = Pin<Box<dyn Stream<Item = btleplug::api::CentralEvent> + Send>>;
async fn wait_for_nuki(
    central: &Adapter,
    events: &mut CentralStream,
    target: &Target,
) -> Result<Peripheral> {
    while let Some(event) = events.next().await {
        // The name may come after the device is first seen, in an update.
        let id = match event {
            CentralEvent::DeviceDiscovered(id) => {
                log::debug!("Discovered device {id:?}");
                id
            }
            CentralEvent::DeviceUpdated(id) => id,
            _ => continue,
        };
        let p = central.peripheral(&id).await?;
        if target.matches(&p).await? {
            log::info!("Found the Smart Lock at {}", p.address());
            return Ok(p);
        }
    }
    Err(Error::NotFound)
}
