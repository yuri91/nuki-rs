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
use btleplug::api::{Central, Manager as _, Peripheral as _, ScanFilter, WriteType};
use btleplug::platform::{Adapter, Manager, Peripheral};
use futures_util::stream::{Stream, StreamExt};
use serde::{Deserialize, Serialize};
use std::pin::Pin;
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
    async fn new(lock_id: &str) -> Result<NukiInner> {
        let manager = Manager::new().await?;

        // get the first bluetooth adapter
        let adapters = manager.adapters().await?;
        let central = adapters.into_iter().next().ok_or(Error::NoAdapter)?;

        let mut events = central.events().await?;
        // start scanning for devices
        log::info!("Scanning for the Smart Lock");
        central.start_scan(ScanFilter::default()).await?;

        // Wait for nuki to be discovered
        let p = wait_for_nuki(&central, &mut events, lock_id).await?;

        central.stop_scan().await?;

        // connect to the device
        p.connect().await?;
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

    async fn new(lock_id: &str) -> Result<NukiUnpaired> {
        let inner = NukiInner::new(lock_id).await?;
        Ok(NukiUnpaired { inner })
    }

    async fn pair(&mut self) -> Result<(AuthState, crypto::Key)> {
        log::info!("Pairing");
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

        let id_type = 0u8;
        let app_id = APP_ID;
        let app_id_bytes = app_id.to_le_bytes();
        let name = b"rustynuke";
        let mut name_bytes = [0u8; 32];
        name_bytes[0..name.len()].copy_from_slice(name);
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
    pub async fn pair(lock_id: &str) -> Result<Nuki> {
        let mut unpaired = NukiUnpaired::new(lock_id).await?;
        match unpaired.pair().await {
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
    /// Connects to a Smart Lock paired earlier, see [`Nuki::get_auth`].
    pub async fn with_auth(lock_id: &str, auth: AuthState) -> Result<Nuki> {
        let shared_key = crypto::get_shared_key(&auth.privkey, &auth.nuki_pubkey)?;
        let inner = NukiInner::new(lock_id).await?;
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
    pub fn get_auth(&self) -> AuthState {
        self.auth.clone()
    }

    async fn receive<REP: message::Decode>(&mut self) -> Result<REP> {
        let data = self
            .inner
            .receive_message(self.inner.keyturner.uuid, message::encrypted_complete)
            .await?;
        let reply = message::decrypt(&data, self.auth.auth_id, &self.shared_key)?;
        log::debug!("<- {reply:?}");
        Ok(reply)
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
        // The lock may report its state first, if the command changed it.
        let mut update = self.send(req).await?;
        loop {
            match update {
                message::LockActionUpdate::States(_) => update = self.receive().await?,
                message::LockActionUpdate::Status(message::Status {
                    status: message::StatusKind::Complete,
                }) => return Ok(()),
                message::LockActionUpdate::Status(status) => {
                    return Err(Error::UnexpectedStatus(status.status));
                }
            }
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

/// Disconnects after a failure, which is the error worth reporting.
async fn disconnect(p: &Peripheral) {
    if let Err(err) = p.disconnect().await {
        log::warn!("Failed to disconnect: {err}");
    }
}

type CentralStream = Pin<Box<dyn Stream<Item = btleplug::api::CentralEvent> + Send>>;
async fn wait_for_nuki(
    central: &Adapter,
    events: &mut CentralStream,
    lock_id: &str,
) -> Result<Peripheral> {
    let expected = format!("Nuki_{lock_id}");
    while let Some(event) = events.next().await {
        let btleplug::api::CentralEvent::DeviceDiscovered(id) = event else {
            continue;
        };
        log::debug!("Discovered device {id:?}");
        let p = central.peripheral(&id).await?;
        let name = p.properties().await?.and_then(|props| props.local_name);
        if name.is_some_and(|name| name.eq_ignore_ascii_case(&expected)) {
            log::info!("Found the Smart Lock at {}", p.address());
            return Ok(p);
        }
    }
    Err(Error::NotFound)
}
