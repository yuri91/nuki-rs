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
use binrw::{BinRead, binrw};

#[binrw]
#[brw(little, repr = u16)]
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum CommandId {
    RequestData = 0x0001,
    PublicKey = 0x0003,
    Challenge = 0x0004,
    AuthorizationAuthenticator = 0x0005,
    AuthorizationData = 0x0006,
    AuthorizationId = 0x0007,
    RemoveUserAuthorization = 0x0008,
    RequestAuthorizationEntries = 0x0009,
    AuthorizationEntry = 0x000A,
    AuthorizationDataInvite = 0x000B,
    KeyturnerStates = 0x000C,
    LockAction = 0x000D,
    Status = 0x000E,
    MostRecentCommand = 0x000F,
    OpeningsClosingsSummary = 0x0010,
    BatteryReport = 0x0011,
    ErrorReport = 0x0012,
    SetConfig = 0x0013,
    RequestConfig = 0x0014,
    Config = 0x0015,
    SetSecurityPin = 0x0019,
    RequestCalibration = 0x001A,
    RequestReboot = 0x001D,
    AuthorizationIdConfirmation = 0x001E,
    AuthorizationIdInvite = 0x001F,
    VerifySecurityPin = 0x0020,
    UpdateTime = 0x0021,
    UpdateUserAuthorization = 0x0025,
    AuthorizationEntryCount = 0x0027,
    RequestLogEntries = 0x0031,
    LogEntry = 0x0032,
    LogEntryCount = 0x0033,
    EnableLogging = 0x0034,
    SetAdvancedConfig = 0x0035,
    RequestAdvancedConfig = 0x0036,
    AdvancedConfig = 0x0037,
    AddTimeControlEntry = 0x0039,
    TimeControlEntryId = 0x003A,
    RemoveTimeControlEntry = 0x003B,
    RequestTimeControlEntries = 0x003C,
    TimeControlEntryCount = 0x003D,
    TimeControlEntry = 0x003E,
    UpdateTimeControlEntry = 0x003F,
    AddKeypadCode = 0x0041,
    KeypadCodeId = 0x0042,
    RequestKeypadCodes = 0x0043,
    KeypadCodeCount = 0x0044,
    KeypadCode = 0x0045,
    UpdateKeypadCode = 0x0046,
    RemoveKeypadCode = 0x0047,
    KeypadAction = 0x0048,
    SimpleLockAction = 0x0100,
}

pub fn parse(cmd: u16) -> anyhow::Result<CommandId> {
    CommandId::read_le(&mut Cursor::new(cmd.to_le_bytes()))
        .map_err(|_| anyhow::anyhow!("Unknown command: {cmd:x}"))
}

impl std::fmt::Display for CommandId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self, f)
    }
}
