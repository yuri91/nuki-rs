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

use binrw::BinWrite;

use super::{Message, SecurityPin};
use crate::command::CommandId;

/// Checks the security PIN, without doing anything else.
#[derive(BinWrite, PartialEq, Eq, Clone, Debug)]
#[bw(little)]
pub struct VerifySecurityPin {
    pub nonce: [u8; 32],
    pub security_pin: SecurityPin,
}
impl Message for VerifySecurityPin {
    const CMD: CommandId = CommandId::VerifySecurityPin;
}

#[derive(BinWrite, PartialEq, Eq, Clone, Debug)]
#[bw(little)]
pub struct RequestReboot {
    pub nonce: [u8; 32],
    pub security_pin: SecurityPin,
}
impl Message for RequestReboot {
    const CMD: CommandId = CommandId::RequestReboot;
}
