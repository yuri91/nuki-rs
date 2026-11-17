/* Nuki-rs: Control a Nuki Smart Lock with the Bluetooth API in Rust.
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
use crate::message;
use btleplug::api::Characteristic;
use btleplug::api::{Central, Manager as _, Peripheral as _, ScanFilter, WriteType};
use btleplug::platform::{Adapter, Manager, Peripheral};
use futures_util::stream::{Stream, StreamExt};
use serde::{Deserialize, Serialize};
use std::pin::Pin;
use uuid::{Uuid, uuid};

use anyhow::{Context, Result, bail};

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
    async fn new() -> Result<NukiInner> {
        let manager = Manager::new().await?;

        // get the first bluetooth adapter
        let adapters = manager.adapters().await?;
        let central = adapters.into_iter().next().context("cannot find adapter")?;

        let mut events = central.events().await?;
        // start scanning for devices
        central.start_scan(ScanFilter::default()).await?;

        // Wait for nuki to be discovered
        let p = wait_for_nuki(&central, &mut events).await?;

        // connect to the device
        p.connect().await?;

        // discover services and characteristics
        p.discover_services().await?;

        // find the characteristic we want
        let chars = p.characteristics();
        let keyturner_pairing = chars
            .iter()
            .find(|c| c.uuid == KEYTURNER_PAIRING_GDIO)
            .context("cannot find Keyturner Pairing Service GDIO")?
            .clone();
        p.subscribe(&keyturner_pairing).await?;
        let keyturner = chars
            .iter()
            .find(|c| c.uuid == KEYTURNER_USDIO)
            .context("cannot find Keyturner Service USDIO")?
            .clone();
        p.subscribe(&keyturner).await?;
        let stream = p.notifications().await?;
        Ok(NukiInner {
            p,
            stream,
            keyturner_pairing,
            keyturner,
        })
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
                log::debug!("Ignored notification: {:?}", n);
                continue;
            }
            buf.extend_from_slice(&n.value);
            if is_complete(&buf)? {
                return Ok(buf);
            }
            log::debug!("Partial message, {} bytes so far", buf.len());
        }
        bail!("Unexpected stream end");
    }
}
impl NukiUnpaired {
    async fn send<REP: message::Decode, REQ: message::Encode>(&mut self, r: &REQ) -> Result<REP> {
        let buf = message::encode(r);
        self.inner
            .p
            .write(&self.inner.keyturner_pairing, &buf, WriteType::WithResponse)
            .await?;
        let data = self
            .inner
            .receive_message(self.inner.keyturner_pairing.uuid, message::plain_complete)
            .await?;
        let reply = message::decode(&data)?;
        Ok(reply)
    }

    async fn new() -> Result<NukiUnpaired> {
        let inner = NukiInner::new().await?;
        Ok(NukiUnpaired { inner })
    }

    async fn pair(mut self) -> Result<Nuki> {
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
        )
        .context("The Smart Lock failed to authenticate itself")?;

        let authenticator = crypto::h1([&auth_id_bytes[..], &nonce_nuki3[..]], &shared_key);

        let req = message::AuthorizationIdConfirmation {
            authenticator,
            auth_id,
        };
        let resp: message::Status = self.send(&req).await?;

        if resp.status != message::StatusKind::Complete {
            bail!("Unexpected final status: ACCEPTED");
        }
        Ok(Nuki {
            auth: AuthState {
                pubkey,
                privkey,
                nuki_pubkey,
                auth_id,
            },
            shared_key,
            inner: self.inner,
        })
    }
}

impl Nuki {
    pub async fn pair() -> Result<Nuki> {
        let nuki = NukiUnpaired::new().await?;
        nuki.pair().await
    }
    pub async fn with_auth(auth: AuthState) -> Result<Nuki> {
        let inner = NukiInner::new().await?;
        let shared_key = crypto::get_shared_key(&auth.privkey, &auth.nuki_pubkey)?;
        Ok(Nuki {
            auth,
            shared_key,
            inner,
        })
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
        Ok(reply)
    }
    async fn send<REP: message::Decode, REQ: message::Encode>(&mut self, r: &REQ) -> Result<REP> {
        let buf = message::encrypt(r, self.auth.auth_id, &self.shared_key);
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
        let resp: message::KeyturnerStates = self.send(&req).await?;

        Ok(resp)
    }
    pub async fn lock_action(&mut self, action: message::LockActionKind) -> Result<()> {
        let req = message::RequestData {
            command: CommandId::Challenge,
        };
        let resp: message::Challenge = self.send(&req).await?;

        let nonce = resp.nonce;
        let req = message::LockAction {
            lock_action: action,
            app_id: APP_ID,
            flags: 0,
            name_suffix: None,
            nonce,
        };
        let resp: message::Status = self.send(&req).await?;
        if resp.status != message::StatusKind::Accepted {
            bail!("Unexpected return status: {:?}", resp.status);
        }

        let resp: message::KeyturnerStates = self.receive().await?;
        if resp.lock_state != message::LockState::Unlocking {
            bail!("Unexpected lock state: {:?}", resp.lock_state);
        }

        let resp: message::KeyturnerStates = self.receive().await?;
        if resp.lock_state != message::LockState::Unlocked {
            bail!("Unexpected lock state: {:?}", resp.lock_state);
        }

        let resp: message::Status = self.send(&req).await?;
        if resp.status != message::StatusKind::Complete {
            bail!("Unexpected return status: {:?}", resp.status);
        }
        Ok(())
    }
}

type CentralStream = Pin<Box<dyn Stream<Item = btleplug::api::CentralEvent> + Send>>;
async fn wait_for_nuki(central: &Adapter, events: &mut CentralStream) -> Result<Peripheral> {
    while let Some(event) = events.next().await {
        let btleplug::api::CentralEvent::DeviceDiscovered(id) = event else {
            continue;
        };
        log::debug!("DeviceDiscovered: {id:?}");
        let p = central.peripheral(&id).await?;
        let name = p.properties().await?.and_then(|props| props.local_name);
        if name.as_deref() == Some("Nuki_2E5F0EFC") {
            log::debug!("Found nuki: {p:?}");
            return Ok(p);
        }
    }
    bail!("Cannot find nuki adapter")
}
