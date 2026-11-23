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
use binrw::{BinRead, BinWrite, binrw};

use super::{Message, SecurityPin, Timestamp, flag, name, name_bytes, unflag};
use crate::command::CommandId;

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
    #[bw(map = |name: &String| name_bytes(name))]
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
