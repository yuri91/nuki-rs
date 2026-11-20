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

use binrw::io::Cursor;
use binrw::{BinRead, BinResult, BinWrite, binread, binrw};

use super::{Decode, Message, SecurityPin, Status, Timestamp, flag, name, name_bytes, unflag};
use crate::command::CommandId;

/// Asks for the authorizations, which the lock sends one message each.
#[derive(BinWrite, PartialEq, Eq, Clone, Debug)]
#[bw(little)]
pub struct RequestAuthorizationEntries {
    pub offset: u16,
    pub count: u16,
    pub nonce: [u8; 32],
    pub security_pin: SecurityPin,
}
impl Message for RequestAuthorizationEntries {
    const CMD: CommandId = CommandId::RequestAuthorizationEntries;
}

/// A user of the lock: an app, a bridge, a fob or a keypad that paired with it.
#[binread]
#[derive(PartialEq, Eq, Clone, Debug)]
#[br(little)]
pub struct AuthorizationEntry {
    pub auth_id: u32,
    pub id_type: IdType,
    #[br(map = name)]
    pub name: String,
    #[br(map = flag)]
    pub enabled: bool,
    /// Whether it can be used through a bridge.
    #[br(map = flag)]
    pub remote_allowed: bool,
    pub date_created: Timestamp,
    pub date_last_active: Timestamp,
    pub lock_count: u16,
    #[br(temp)]
    time_limited: u8,
    // The specification says the limit follows only if the flag is set, but
    // a Smart Lock 3.0 always sends it, zeroed when there is none.
    #[br(temp, try)]
    limit: Option<TimeLimit>,
    /// When it can be used, if not always.
    #[br(calc = limit.filter(|_| time_limited != 0))]
    pub time_limit: Option<TimeLimit>,
}
impl Message for AuthorizationEntry {
    const CMD: CommandId = CommandId::AuthorizationEntry;
}
impl AuthorizationEntry {
    /// The part of the authorization that can be changed.
    pub fn settings(&self) -> AuthorizationSettings {
        AuthorizationSettings {
            auth_id: self.auth_id,
            name: self.name.clone(),
            enabled: self.enabled,
            remote_allowed: self.remote_allowed,
            time_limit: self.time_limit.clone(),
        }
    }
}
#[derive(BinRead, PartialEq, Eq, Clone, Copy, Debug)]
#[br(repr = u8)]
pub enum IdType {
    App = 0x00,
    Bridge = 0x01,
    Fob = 0x02,
    Keypad = 0x03,
    DoorSensor = 0x04,
    Keypad2 = 0x05,
}
/// The times at which an authorization can be used.
#[binrw]
#[derive(PartialEq, Eq, Clone, Debug, Default)]
#[brw(little)]
pub struct TimeLimit {
    pub allowed_from: Timestamp,
    pub allowed_until: Timestamp,
    /// One bit per day, from Monday (`0x40`) to Sunday (`0x01`); 0 for all.
    pub allowed_weekdays: u8,
    /// Hour and minute.
    pub allowed_from_time: [u8; 2],
    /// Hour and minute.
    pub allowed_until_time: [u8; 2],
}

#[derive(BinRead, PartialEq, Eq, Clone, Debug)]
#[br(little)]
pub struct AuthorizationEntryCount {
    pub count: u16,
}
impl Message for AuthorizationEntryCount {
    const CMD: CommandId = CommandId::AuthorizationEntryCount;
}

/// The part of an authorization that can be changed. The lock only takes all
/// of it at once, so start from [`AuthorizationEntry::settings`].
#[derive(BinWrite, PartialEq, Eq, Clone, Debug)]
#[bw(little)]
pub struct AuthorizationSettings {
    pub auth_id: u32,
    /// At most 32 bytes; a longer name is cut.
    #[bw(map = |name: &String| name_bytes(name))]
    pub name: String,
    #[bw(map = unflag)]
    pub enabled: bool,
    #[bw(map = unflag)]
    pub remote_allowed: bool,
    #[bw(write_with = write_time_limit)]
    pub time_limit: Option<TimeLimit>,
}

/// Writes the flag saying whether there is a time limit, then the limit,
/// which the lock expects even when there is none.
#[binrw::writer(writer, endian)]
fn write_time_limit(limit: &Option<TimeLimit>) -> BinResult<()> {
    u8::from(limit.is_some()).write_options(writer, endian, ())?;
    limit
        .clone()
        .unwrap_or_default()
        .write_options(writer, endian, ())
}

#[derive(BinWrite, PartialEq, Eq, Clone, Debug)]
#[bw(little)]
pub struct UpdateAuthorizationEntry {
    pub settings: AuthorizationSettings,
    pub nonce: [u8; 32],
    pub security_pin: SecurityPin,
}
impl Message for UpdateAuthorizationEntry {
    const CMD: CommandId = CommandId::UpdateUserAuthorization;
}

#[derive(BinWrite, PartialEq, Eq, Clone, Debug)]
#[bw(little)]
pub struct RemoveAuthorizationEntry {
    pub auth_id: u32,
    pub nonce: [u8; 32],
    pub security_pin: SecurityPin,
}
impl Message for RemoveAuthorizationEntry {
    const CMD: CommandId = CommandId::RemoveUserAuthorization;
}

/// What the lock sends in reply to [`RequestAuthorizationEntries`].
#[derive(Debug)]
pub enum AuthorizationUpdate {
    Entry(AuthorizationEntry),
    Count(AuthorizationEntryCount),
    Status(Status),
}
impl Decode for AuthorizationUpdate {
    fn decode_body(cmd: CommandId, cur: &mut Cursor<&[u8]>) -> Option<BinResult<Self>> {
        AuthorizationEntry::decode_body(cmd, cur)
            .map(|r| r.map(Self::Entry))
            .or_else(|| AuthorizationEntryCount::decode_body(cmd, cur).map(|r| r.map(Self::Count)))
            .or_else(|| Status::decode_body(cmd, cur).map(|r| r.map(Self::Status)))
    }
}
