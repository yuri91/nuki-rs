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
use binrw::{BinRead, BinResult, BinWrite, binread, binrw};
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

/// A date and time as the lock sends it, in the lock's local time.
#[binrw]
#[derive(PartialEq, Eq, Clone, Copy, Default)]
#[brw(little)]
pub struct Timestamp {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}
impl std::fmt::Display for Timestamp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }
}
impl std::fmt::Debug for Timestamp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self}")
    }
}

/// The security PIN, which is kept out of the log.
#[derive(BinWrite, PartialEq, Eq, Clone, Copy)]
#[bw(little)]
pub struct SecurityPin(pub u16);
impl std::fmt::Debug for SecurityPin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<hidden>")
    }
}

/// A flag the lock sends as a byte.
fn flag(byte: u8) -> bool {
    byte != 0
}

/// The longest name the lock can hold, in bytes.
pub const NAME_LEN: usize = 32;

fn unname(name: &String) -> [u8; NAME_LEN] {
    let mut len = name.len().min(NAME_LEN);
    while !name.is_char_boundary(len) {
        len -= 1;
    }
    let mut bytes = [0; NAME_LEN];
    bytes[..len].copy_from_slice(&name.as_bytes()[..len]);
    bytes
}

fn unflag(flag: &bool) -> u8 {
    u8::from(*flag)
}

/// A name the lock sends as a fixed size, zero padded field.
fn name(bytes: [u8; 32]) -> String {
    let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..len]).into_owned()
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

#[derive(BinWrite, PartialEq, Eq, Clone, Debug)]
#[bw(little)]
pub struct RequestData {
    pub command: CommandId,
}
impl Message for RequestData {
    const CMD: CommandId = CommandId::RequestData;
}

/// Requests a message that takes no parameters besides the nonce of a
/// [`Challenge`]: [`Config`] or [`AdvancedConfig`].
#[derive(BinWrite, PartialEq, Eq, Clone, Debug)]
#[bw(little)]
pub struct RequestConfig {
    pub nonce: [u8; 32],
}
impl Message for RequestConfig {
    const CMD: CommandId = CommandId::RequestConfig;
}

#[derive(BinRead, PartialEq, Clone, Debug)]
#[br(little)]
pub struct Config {
    pub nuki_id: u32,
    #[br(map = name)]
    pub name: String,
    pub latitude: f32,
    pub longitude: f32,
    #[br(map = flag)]
    pub auto_unlatch: bool,
    #[br(map = flag)]
    pub pairing_enabled: bool,
    #[br(map = flag)]
    pub button_enabled: bool,
    #[br(map = flag)]
    pub led_enabled: bool,
    /// From 0 (off) to 5.
    pub led_brightness: u8,
    pub current_time: Timestamp,
    /// In minutes from UTC.
    pub timezone_offset: i16,
    pub dst_mode: DstMode,
    #[br(map = flag)]
    pub has_fob: bool,
    pub fob_action_1: FobAction,
    pub fob_action_2: FobAction,
    pub fob_action_3: FobAction,
    #[br(map = flag)]
    pub single_lock: bool,
    pub advertising_mode: AdvertisingMode,
    #[br(map = flag)]
    pub has_keypad: bool,
    pub firmware_version: [u8; 3],
    pub hardware_revision: [u8; 2],
    pub homekit_status: HomeKitStatus,
    /// See the specification's list of timezone ids; `0xffff` if unsupported.
    pub timezone_id: u16,

    // The remaining fields were added with later generations.
    /// 4 for a Smart Lock 3.0 or 4th generation, 5 for a Smart Lock Ultra.
    #[br(try)]
    pub device_type: Option<u8>,
    /// Bit 0: WiFi; bit 1: Thread/Matter.
    #[br(try)]
    pub capabilities: Option<u8>,
    #[br(try)]
    pub has_keypad_2: Option<u8>,
    #[br(try)]
    pub matter_status: Option<u8>,
    /// Whatever follows, undecoded.
    #[br(parse_with = until_eof)]
    pub extra: Vec<u8>,
}
#[binrw]
#[derive(PartialEq, Eq, Clone, Copy, Debug)]
#[brw(repr = u8)]
pub enum DstMode {
    Disabled = 0x00,
    European = 0x01,
}
#[binrw]
#[derive(PartialEq, Eq, Clone, Copy, Debug)]
#[brw(repr = u8)]
pub enum FobAction {
    NoAction = 0x00,
    Unlock = 0x01,
    Lock = 0x02,
    LockNGo = 0x03,
    Intelligent = 0x04,
}
#[binrw]
#[derive(PartialEq, Eq, Clone, Copy, Debug)]
#[brw(repr = u8)]
pub enum AdvertisingMode {
    Automatic = 0x00,
    Normal = 0x01,
    Slow = 0x02,
    Slowest = 0x03,
}
#[derive(BinRead, PartialEq, Eq, Clone, Copy, Debug)]
#[br(repr = u8)]
pub enum HomeKitStatus {
    NotAvailable = 0x00,
    Disabled = 0x01,
    Enabled = 0x02,
    EnabledAndPaired = 0x03,
}
impl Message for Config {
    const CMD: CommandId = CommandId::Config;
}
impl Config {
    /// The part of the configuration that can be changed.
    pub fn settings(&self) -> ConfigSettings {
        ConfigSettings {
            name: self.name.clone(),
            latitude: self.latitude,
            longitude: self.longitude,
            auto_unlatch: self.auto_unlatch,
            pairing_enabled: self.pairing_enabled,
            button_enabled: self.button_enabled,
            led_enabled: self.led_enabled,
            led_brightness: self.led_brightness,
            timezone_offset: self.timezone_offset,
            dst_mode: self.dst_mode,
            fob_action_1: self.fob_action_1,
            fob_action_2: self.fob_action_2,
            fob_action_3: self.fob_action_3,
            single_lock: self.single_lock,
            advertising_mode: self.advertising_mode,
            timezone_id: self.timezone_id,
        }
    }
}

/// The part of the configuration that can be changed. The lock only takes
/// all of it at once, so start from [`Config::settings`].
#[derive(BinWrite, PartialEq, Clone, Debug)]
#[bw(little)]
pub struct ConfigSettings {
    /// At most 32 bytes; a longer name is cut.
    #[bw(map = unname)]
    pub name: String,
    pub latitude: f32,
    pub longitude: f32,
    #[bw(map = unflag)]
    pub auto_unlatch: bool,
    #[bw(map = unflag)]
    pub pairing_enabled: bool,
    #[bw(map = unflag)]
    pub button_enabled: bool,
    #[bw(map = unflag)]
    pub led_enabled: bool,
    /// From 0 (off) to 5.
    pub led_brightness: u8,
    /// In minutes from UTC.
    pub timezone_offset: i16,
    pub dst_mode: DstMode,
    pub fob_action_1: FobAction,
    pub fob_action_2: FobAction,
    pub fob_action_3: FobAction,
    #[bw(map = unflag)]
    pub single_lock: bool,
    pub advertising_mode: AdvertisingMode,
    /// See the specification's list of timezone ids; `0xffff` if unsupported.
    pub timezone_id: u16,
}

#[derive(BinWrite, PartialEq, Clone, Debug)]
#[bw(little)]
pub struct SetConfig {
    pub settings: ConfigSettings,
    pub nonce: [u8; 32],
    pub security_pin: SecurityPin,
}
impl Message for SetConfig {
    const CMD: CommandId = CommandId::SetConfig;
}

#[derive(BinWrite, PartialEq, Eq, Clone, Debug)]
#[bw(little)]
pub struct RequestAdvancedConfig {
    pub nonce: [u8; 32],
}
impl Message for RequestAdvancedConfig {
    const CMD: CommandId = CommandId::RequestAdvancedConfig;
}

#[derive(BinRead, PartialEq, Eq, Clone, Debug)]
#[br(little)]
pub struct AdvancedConfig {
    /// The total rotation reached during calibration.
    pub total_degrees: u16,
    pub settings: AdvancedSettings,
}

/// The part of the advanced configuration that can be changed. The lock only
/// takes all of it at once, so start from the [`AdvancedConfig`] it reports.
#[binrw]
#[derive(PartialEq, Eq, Clone, Debug)]
#[brw(little)]
pub struct AdvancedSettings {
    pub unlocked_position_offset_degrees: i16,
    pub locked_position_offset_degrees: i16,
    pub single_locked_position_offset_degrees: i16,
    pub unlocked_to_locked_transition_offset_degrees: i16,
    /// In seconds.
    pub lock_n_go_timeout: u8,
    pub single_button_press_action: ButtonAction,
    pub double_button_press_action: ButtonAction,
    #[br(map = flag)]
    #[bw(map = unflag)]
    pub detached_cylinder: bool,
    pub battery_type: BatteryType,
    #[br(map = flag)]
    #[bw(map = unflag)]
    pub automatic_battery_type_detection: bool,
    /// In seconds.
    pub unlatch_duration: u8,
    /// In seconds.
    pub auto_lock_timeout: u16,
    #[br(map = flag)]
    #[bw(map = unflag)]
    pub auto_unlock_disabled: bool,
    #[br(map = flag)]
    #[bw(map = unflag)]
    pub nightmode_enabled: bool,
    /// Hour and minute.
    pub nightmode_start_time: [u8; 2],
    /// Hour and minute.
    pub nightmode_end_time: [u8; 2],
    #[br(map = flag)]
    #[bw(map = unflag)]
    pub nightmode_auto_lock_enabled: bool,
    #[br(map = flag)]
    #[bw(map = unflag)]
    pub nightmode_auto_unlock_disabled: bool,
    #[br(map = flag)]
    #[bw(map = unflag)]
    pub nightmode_immediate_lock_on_start: bool,
    #[br(map = flag)]
    #[bw(map = unflag)]
    pub auto_lock_enabled: bool,

    // The remaining fields were added with later generations. They are sent
    // back as received, so that the lock gets the layout it uses itself.
    /// 0: disabled, 1: enabled, `0xff`: not supported.
    #[br(try)]
    pub immediate_auto_lock_enabled: Option<u8>,
    #[br(try)]
    pub auto_update_enabled: Option<u8>,
    /// Smart Lock Ultra only. 0: standard, 1: insane, 2: gentle.
    #[br(try)]
    pub motor_speed: Option<u8>,
    /// Smart Lock Ultra only.
    #[br(try)]
    pub slow_speed_during_nightmode: Option<u8>,
    /// Whatever follows, undecoded.
    #[br(parse_with = until_eof)]
    pub extra: Vec<u8>,
}
#[binrw]
#[derive(PartialEq, Eq, Clone, Copy, Debug)]
#[brw(repr = u8)]
pub enum ButtonAction {
    NoAction = 0x00,
    Intelligent = 0x01,
    Unlock = 0x02,
    Lock = 0x03,
    Unlatch = 0x04,
    LockNGo = 0x05,
    ShowStatus = 0x06,
}
#[binrw]
#[derive(PartialEq, Eq, Clone, Copy, Debug)]
#[brw(repr = u8)]
pub enum BatteryType {
    Alkali = 0x00,
    Accumulators = 0x01,
    Lithium = 0x02,
}
impl Message for AdvancedConfig {
    const CMD: CommandId = CommandId::AdvancedConfig;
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

#[derive(BinWrite, PartialEq, Eq, Clone, Debug)]
#[bw(little)]
pub struct SetAdvancedConfig {
    pub settings: AdvancedSettings,
    pub nonce: [u8; 32],
    pub security_pin: SecurityPin,
}
impl Message for SetAdvancedConfig {
    const CMD: CommandId = CommandId::SetAdvancedConfig;
}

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
    #[bw(map = unname)]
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
