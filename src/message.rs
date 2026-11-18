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

use binrw::helpers::until_eof;
use binrw::io::{Cursor, NoSeek};
use binrw::{BinRead, BinResult, BinWrite, binread};
use dryoc::constants::CRYPTO_SECRETBOX_MACBYTES;

use crate::command::{self, CommandId};
use crate::crc;
use crate::crypto;
use crate::error::{Error, ErrorCode, Result};

pub trait Message: std::fmt::Debug {
    const CMD: CommandId;
}
/// A message the client can send.
pub trait Encode: Message + for<'a> BinWrite<Args<'a> = ()> {}
impl<M: Message + for<'a> BinWrite<Args<'a> = ()>> Encode for M {}
/// A message, or a choice of messages, the client can receive.
pub trait Decode: Sized + std::fmt::Debug {
    /// Decodes the body of a `cmd` message, or returns `None` if `cmd` is not
    /// a command this type represents.
    fn decode_body(cmd: CommandId, cur: &mut Cursor<&[u8]>) -> Option<BinResult<Self>>;
}
impl<M: Message + for<'a> BinRead<Args<'a> = ()>> Decode for M {
    fn decode_body(cmd: CommandId, cur: &mut Cursor<&[u8]>) -> Option<BinResult<Self>> {
        (cmd == M::CMD).then(|| M::read_le(cur))
    }
}

#[derive(BinRead, PartialEq, Eq, Clone, Debug)]
#[br(little)]
pub struct ErrorReport {
    #[br(map = |code: u8| ErrorCode::from(code))]
    pub error_code: ErrorCode,
    pub command: CommandId,
}
impl Message for ErrorReport {
    const CMD: CommandId = CommandId::ErrorReport;
}

#[derive(BinRead, BinWrite, PartialEq, Eq, Clone, Debug)]
#[brw(little)]
pub struct PublicKey {
    pub key: crypto::PublicKey,
}
impl Message for PublicKey {
    const CMD: CommandId = CommandId::PublicKey;
}

#[derive(BinRead, PartialEq, Eq, Clone, Debug)]
#[br(little)]
pub struct Challenge {
    pub nonce: [u8; 32],
}
impl Message for Challenge {
    const CMD: CommandId = CommandId::Challenge;
}

#[derive(BinWrite, PartialEq, Eq, Clone, Debug)]
#[bw(little)]
pub struct AuthorizationAuthenticator {
    pub authenticator: [u8; 32],
}
impl Message for AuthorizationAuthenticator {
    const CMD: CommandId = CommandId::AuthorizationAuthenticator;
}

#[derive(BinWrite, PartialEq, Eq, Clone, Debug)]
#[bw(little)]
pub struct AuthorizationData {
    pub authenticator: [u8; 32],
    pub id_type: u8,
    pub app_id: u32,
    pub name: [u8; 32],
    pub nonce: [u8; 32],
}
impl Message for AuthorizationData {
    const CMD: CommandId = CommandId::AuthorizationData;
}

#[derive(BinRead, PartialEq, Eq, Clone, Debug)]
#[br(little)]
pub struct AuthorizationId {
    pub authenticator: [u8; 32],
    pub auth_id: u32,
    pub uuid: [u8; 16],
    pub nonce: [u8; 32],
}
impl Message for AuthorizationId {
    const CMD: CommandId = CommandId::AuthorizationId;
}

#[derive(BinWrite, PartialEq, Eq, Clone, Debug)]
#[bw(little)]
pub struct AuthorizationIdConfirmation {
    pub authenticator: [u8; 32],
    pub auth_id: u32,
}
impl Message for AuthorizationIdConfirmation {
    const CMD: CommandId = CommandId::AuthorizationIdConfirmation;
}

#[derive(BinRead, PartialEq, Eq, Clone, Debug)]
#[br(little)]
pub struct Status {
    pub status: StatusKind,
}
#[derive(BinRead, PartialEq, Eq, Clone, Copy, Debug)]
#[br(repr = u8)]
pub enum StatusKind {
    Complete = 0x00,
    Accepted = 0x01,
}
impl Message for Status {
    const CMD: CommandId = CommandId::Status;
}

#[binread]
#[derive(PartialEq, Eq, Clone, Debug)]
#[br(little)]
pub struct KeyturnerStates {
    pub nuki_state: NukiState,
    pub lock_state: LockState,
    pub trigger: Trigger,
    pub current_time: [u8; 7],
    pub timezone_offset: i16,

    #[br(temp)]
    critical_battery_state: u8,
    #[br(calc = critical_battery_state & 0x01 == 0x01)]
    pub battery_critical: bool,
    #[br(calc = critical_battery_state & 0x02 == 0x02)]
    pub battery_charging: bool,
    #[br(calc = (critical_battery_state & 0xfc) >> 1)]
    pub battery_percentage: u8,

    pub config_update_count: u8,
    pub lock_n_go_timer: u8,
    pub last_lock_action: u8,
    pub last_lock_action_trigger: Trigger,
    pub last_lock_action_completion_status: u8,
    pub door_sensor_state: DoorSensorState,

    // The remaining fields were added over time, so how many of them are
    // present depends on the lock generation and its firmware.
    #[br(try)]
    pub nightmode_active: Option<u8>,
    #[br(try)]
    pub accessory_battery_state: Option<u8>,
    #[br(try)]
    pub remote_access_status: Option<u8>,
    #[br(try)]
    pub ble_connection_strength: Option<i8>,
    #[br(try)]
    pub wifi_connection_strength: Option<i8>,
    #[br(try)]
    pub wifi_connection_status: Option<u8>,
    #[br(try)]
    pub mqtt_connection_status: Option<u8>,
    #[br(try)]
    pub thread_connection_status: Option<u8>,
    // Tolerate fields newer than this implementation.
    #[br(temp, parse_with = until_eof)]
    _unknown: Vec<u8>,
}
#[derive(BinRead, PartialEq, Eq, Clone, Copy, Debug)]
#[br(repr = u8)]
pub enum NukiState {
    Uninitialized = 0x00,
    PairingMode = 0x01,
    DoorMode = 0x02,
    MaintenanceMode = 0x04,
}
#[derive(BinRead, PartialEq, Eq, Clone, Copy, Debug)]
#[br(repr = u8)]
pub enum LockState {
    Uncalibrated = 0x00,
    Locked = 0x01,
    Unlocking = 0x02,
    Unlocked = 0x03,
    Locking = 0x04,
    Unlatched = 0x05,
    UnlockedLockNGo = 0x06,
    Unlatching = 0x07,
    Calibration = 0xfc,
    BootRun = 0xfd,
    MotorBlocked = 0xfe,
    Undefined = 0xff,
}
#[derive(BinRead, PartialEq, Eq, Clone, Copy, Debug)]
#[br(repr = u8)]
pub enum Trigger {
    System = 0x00,
    Manual = 0x01,
    Button = 0x02,
    Automatic = 0x03,
    AutoLock = 0x06,
}
#[derive(BinRead, PartialEq, Eq, Clone, Copy, Debug)]
#[br(repr = u8)]
pub enum DoorSensorState {
    Unavailable = 0x00,
    Deactivated = 0x01,
    DoorClosed = 0x02,
    DoorOpened = 0x03,
    DoorStateUnknown = 0x04,
    Calibrating = 0x05,
    Uncalibrated = 0x10,
    Tampered = 0xf0,
    Unknown = 0xff,
}
impl Message for KeyturnerStates {
    const CMD: CommandId = CommandId::KeyturnerStates;
}

#[derive(BinWrite, PartialEq, Eq, Clone, Debug)]
#[bw(little)]
pub struct LockAction {
    pub lock_action: LockActionKind,
    pub app_id: u32,
    pub flags: u8,
    pub name_suffix: Option<[u8; 20]>,
    pub nonce: [u8; 32],
}
#[derive(BinWrite, PartialEq, Eq, Clone, Copy, Debug)]
#[bw(repr = u8)]
pub enum LockActionKind {
    Unlock = 0x01,
    Lock = 0x02,
    Unlatch = 0x03,
    LockNGo = 0x04,
    LockNGoWithUnlatch = 0x05,
    FullLock = 0x06,
    FobAction1 = 0x81,
    FobAction2 = 0x82,
    FobAction3 = 0x83,
}
impl Message for LockAction {
    const CMD: CommandId = CommandId::LockAction;
}

#[derive(BinWrite, PartialEq, Eq, Clone, Debug)]
#[bw(little)]
pub struct RequestData {
    pub command: CommandId,
}
impl Message for RequestData {
    const CMD: CommandId = CommandId::RequestData;
}

/// What the lock sends while it carries out a lock action.
#[derive(Debug)]
pub enum LockActionUpdate {
    States(KeyturnerStates),
    Status(Status),
}
impl Decode for LockActionUpdate {
    fn decode_body(cmd: CommandId, cur: &mut Cursor<&[u8]>) -> Option<BinResult<Self>> {
        KeyturnerStates::decode_body(cmd, cur)
            .map(|r| r.map(Self::States))
            .or_else(|| Status::decode_body(cmd, cur).map(|r| r.map(Self::Status)))
    }
}

fn decode_inner<M: Decode>(data: &[u8]) -> Result<M> {
    log::trace!("Plaintext: {data:02x?}");
    let mut cur = Cursor::new(data);
    let cmd = u16::read_le(&mut cur).map_err(|_| Error::Truncated)?;
    let cmd = command::parse(cmd)?;
    let invalid = |source| Error::InvalidMessage {
        command: cmd,
        data: data.to_vec(),
        source,
    };
    let msg = match M::decode_body(cmd, &mut cur) {
        Some(msg) => msg.map_err(invalid)?,
        None if cmd == ErrorReport::CMD => {
            let report = ErrorReport::read_le(&mut cur).map_err(invalid)?;
            return Err(Error::Rejected {
                code: report.error_code,
                command: report.command,
            });
        }
        None => return Err(Error::UnexpectedCommand(cmd)),
    };
    let decoded = cur.position() as usize;
    if decoded != data.len() {
        return Err(Error::Length {
            expected: decoded,
            received: data.len(),
        });
    }
    Ok(msg)
}

pub fn decode<M: Decode>(payload: &[u8]) -> Result<M> {
    let data = crc::unwrap(payload)?;
    decode_inner(data)
}

fn encode_inner<M: Encode>(m: &M, buf: &mut Vec<u8>) {
    let mut writer = NoSeek::new(buf);
    M::CMD
        .write_le(&mut writer)
        .and_then(|()| m.write_le(&mut writer))
        .expect("writing to a Vec cannot fail");
}

pub fn encode<M: Encode>(m: &M) -> Vec<u8> {
    let mut buf = Vec::new();
    encode_inner(m, &mut buf);
    crc::wrap(&mut buf);
    buf
}

pub fn encrypt<M: Encode>(msg: &M, auth_id: u32, key: &crypto::Key) -> Vec<u8> {
    let mut plain = Vec::new();
    plain.extend_from_slice(&auth_id.to_le_bytes());
    encode_inner(msg, &mut plain);
    crc::wrap(&mut plain);
    let nonce = crypto::gen_nonce();
    let mut payload = Vec::new();
    payload.extend_from_slice(&nonce);
    payload.extend_from_slice(&auth_id.to_le_bytes());
    let len = (plain.len() + CRYPTO_SECRETBOX_MACBYTES) as u16;
    payload.extend_from_slice(&len.to_le_bytes());
    crypto::encrypt(&mut payload, &plain, &nonce, key).unwrap();
    payload
}

/// The unencrypted prefix (ADATA) of an encrypted message.
#[derive(BinRead, Debug)]
#[br(little)]
struct EncryptedHeader {
    nonce: crypto::Nonce,
    auth_id: u32,
    len: u16,
}

/// Size of the unencrypted prefix: nonce, authorization id and length.
const ENCRYPTED_HEADER_LEN: usize = 24 + 4 + 2;
/// Whether `buf`, the indications received so far, holds a whole unencrypted
/// message. These carry no length field, but every message the lock sends
/// unencrypted has a fixed size, known from its command identifier.
pub fn plain_complete(buf: &[u8]) -> Result<bool> {
    let Some(cmd) = buf.first_chunk::<2>() else {
        return Ok(false);
    };
    let cmd = command::parse(u16::from_le_bytes(*cmd))?;
    let payload_len = match cmd {
        CommandId::PublicKey | CommandId::Challenge => 32,
        CommandId::AuthorizationId => 32 + 4 + 16 + 32,
        CommandId::Status => 1,
        CommandId::ErrorReport => 1 + 2,
        _ => return Err(Error::UnexpectedCommand(cmd)),
    };
    // Command identifier, payload and CRC.
    complete(buf, 2 + payload_len + 2)
}

/// Whether `buf`, the indications received so far, holds a whole encrypted
/// message, according to the length in its header.
pub fn encrypted_complete(buf: &[u8]) -> Result<bool> {
    let Some(header) = buf.first_chunk::<ENCRYPTED_HEADER_LEN>() else {
        return Ok(false);
    };
    let len = u16::from_le_bytes([header[28], header[29]]) as usize;
    complete(buf, ENCRYPTED_HEADER_LEN + len)
}

/// Whether all `expected` bytes of a message have arrived in `buf`.
fn complete(buf: &[u8], expected: usize) -> Result<bool> {
    if buf.len() > expected {
        return Err(Error::Length {
            expected,
            received: buf.len(),
        });
    }
    Ok(buf.len() == expected)
}

pub fn decrypt<M: Decode>(payload: &[u8], auth_id: u32, key: &crypto::Key) -> Result<M> {
    let mut cur = Cursor::new(payload);
    let header = EncryptedHeader::read(&mut cur).map_err(|_| Error::Truncated)?;
    if header.auth_id != auth_id {
        return Err(Error::AuthId {
            expected: auth_id,
            found: header.auth_id,
        });
    }
    let encrypted = &payload[cur.position() as usize..];
    if header.len as usize != encrypted.len() {
        return Err(Error::Length {
            expected: header.len as usize,
            received: encrypted.len(),
        });
    }
    let plain = crypto::decrypt(encrypted, &header.nonce, key)?;
    let data = crc::unwrap(&plain)?;
    let mut cur = Cursor::new(data);
    let auth_id_inner = u32::read_le(&mut cur).map_err(|_| Error::Truncated)?;
    if auth_id_inner != header.auth_id {
        return Err(Error::AuthId {
            expected: header.auth_id,
            found: auth_id_inner,
        });
    }
    decode_inner(&data[cur.position() as usize..])
}
