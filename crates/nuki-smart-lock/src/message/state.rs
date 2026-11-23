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
use binrw::io::Cursor;
use binrw::{BinRead, BinResult, BinWrite, binread};

use super::{Decode, Message, Status, Timestamp};
use crate::command::CommandId;

#[binread]
#[derive(PartialEq, Eq, Clone, Debug)]
#[br(little)]
pub struct KeyturnerStates {
    pub nuki_state: NukiState,
    pub lock_state: LockState,
    pub trigger: Trigger,
    pub current_time: Timestamp,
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
    /// Whatever follows, undecoded. From the 4th generation on the
    /// specification defines six connectivity fields here; a Smart Lock 3.0
    /// (firmware 3.9.5) sends five bytes that do not match them.
    #[br(parse_with = until_eof)]
    pub extra: Vec<u8>,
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

#[binread]
#[derive(PartialEq, Eq, Clone, Debug)]
#[br(little)]
pub struct BatteryReport {
    /// Energy used by the last lock action, in mWs.
    pub battery_drain: u16,
    /// In mV.
    pub battery_voltage: u16,

    // The specification describes a plain flag here, but a Smart Lock 3.0
    // sends the same bit field as in the keyturner states.
    #[br(temp)]
    critical_battery_state: u8,
    #[br(calc = critical_battery_state & 0x01 == 0x01)]
    pub battery_critical: bool,
    #[br(calc = critical_battery_state & 0x02 == 0x02)]
    pub battery_charging: bool,
    #[br(calc = (critical_battery_state & 0xfc) >> 1)]
    pub battery_percentage: u8,

    /// The last lock action, or 0 if there was none.
    pub lock_action: u8,
    /// Voltage at the start of the last lock action, in mV.
    pub start_voltage: u16,
    /// Lowest voltage during the last lock action, in mV.
    pub lowest_voltage: u16,
    /// Distance turned during the last lock action, in degrees.
    pub lock_distance: u16,
    /// Die temperature at the start of the last lock action.
    pub start_temperature: i8,
    /// Highest motor current during the last lock action, in mA.
    pub max_turn_current: u16,
    /// In mΩ.
    pub battery_resistance: u16,
}
impl Message for BatteryReport {
    const CMD: CommandId = CommandId::BatteryReport;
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
