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

use binrw::{BinRead, BinWrite};

use super::Message;
use crate::command::CommandId;
use crate::crypto;

#[derive(BinRead, BinWrite, PartialEq, Eq, Clone, Debug)]
#[brw(little)]
pub struct PublicKey {
    pub key: crypto::PublicKey,
}
impl Message for PublicKey {
    const CMD: CommandId = CommandId::PublicKey;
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
