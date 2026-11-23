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
use binrw::{BinRead, BinResult, BinWrite};

use super::{Decode, Message, SecurityPin, Status, Timestamp, name, unflag};
use crate::command::CommandId;

/// Asks for entries of the activity log, which the lock sends one message each.
#[derive(BinWrite, PartialEq, Eq, Clone, Debug)]
#[bw(little)]
pub struct RequestLogEntries {
    /// Entries before or after this index, depending on the order, are
    /// sent; 0 to start from the oldest or the most recent one.
    pub start_index: u32,
    pub count: u16,
    pub sort_order: SortOrder,
    /// Whether to send a [`LogEntryCount`] first.
    #[bw(map = unflag)]
    pub total_count: bool,
    pub nonce: [u8; 32],
    pub security_pin: SecurityPin,
}
impl Message for RequestLogEntries {
    const CMD: CommandId = CommandId::RequestLogEntries;
}
#[derive(BinWrite, PartialEq, Eq, Clone, Copy, Debug)]
#[bw(repr = u8)]
pub enum SortOrder {
    Ascending = 0x00,
    Descending = 0x01,
}

/// Something the lock did or noticed.
#[derive(BinRead, PartialEq, Eq, Clone, Debug)]
#[br(little)]
pub struct LogEntry {
    pub index: u32,
    pub timestamp: Timestamp,
    /// The authorization that caused it, see [`AuthorizationEntry`](super::AuthorizationEntry).
    pub auth_id: u32,
    /// The name of that authorization.
    #[br(map = name)]
    pub name: String,
    /// What kind of entry this is, which decides what `data` holds. See
    /// [`LogEntry::description`].
    pub kind: u8,
    #[br(parse_with = until_eof)]
    pub data: Vec<u8>,
}
impl Message for LogEntry {
    const CMD: CommandId = CommandId::LogEntry;
}
impl LogEntry {
    /// What happened, in words. Kinds and values this library does not know
    /// are given as numbers.
    pub fn description(&self) -> String {
        let on_off = |byte: u8| if byte == 0 { "disabled" } else { "enabled" };
        match (self.kind, self.data.as_slice()) {
            (0x01, &[enabled]) => format!("logging {}", on_off(enabled)),
            // The specification gives four bytes; a Smart Lock 3.0 sends a
            // fifth one, zero in all the entries seen.
            (0x02..=0x04, &[action, trigger, _flags, completion, ..]) => {
                let what = match self.kind {
                    0x03 => "calibration, ",
                    0x04 => "initialization run, ",
                    _ => "",
                };
                format!(
                    "{what}{} ({}): {}",
                    lock_action(action),
                    trigger_name(trigger),
                    completion_status(completion)
                )
            }
            (0x05, &[action, source, completion, id_low, id_high]) => format!(
                "keypad {} (source {source}, code {}): {}",
                lock_action(action),
                u16::from_le_bytes([id_low, id_high]),
                completion_status(completion)
            ),
            // The specification gives one byte; a Smart Lock 3.0 sends four
            // more, of unknown meaning.
            (0x06, &[state, ..]) => match state {
                0x00 => "door opened".into(),
                0x01 => "door closed".into(),
                0x02 => "door sensor jammed".into(),
                0x03 => "door sensor tampered".into(),
                other => format!("door sensor state {other:#04x}"),
            },
            (0x07, &[enabled]) => format!("door sensor logging {}", on_off(enabled)),
            (kind, data) => format!("kind {kind:#04x}, data {data:02x?}"),
        }
    }
}

fn lock_action(action: u8) -> String {
    match action {
        0x01 => "unlock".into(),
        0x02 => "lock".into(),
        0x03 => "unlatch".into(),
        0x04 => "lock 'n' go".into(),
        0x05 => "lock 'n' go with unlatch".into(),
        0x06 => "full lock".into(),
        0x81 => "fob action 1".into(),
        0x82 => "fob action 2".into(),
        0x83 => "fob action 3".into(),
        other => format!("action {other:#04x}"),
    }
}

fn trigger_name(trigger: u8) -> String {
    match trigger {
        0x00 => "system".into(),
        0x01 => "manual".into(),
        0x02 => "button".into(),
        0x03 => "automatic".into(),
        0x06 => "auto lock".into(),
        other => format!("trigger {other:#04x}"),
    }
}

fn completion_status(status: u8) -> String {
    match status {
        0x00 => "success".into(),
        0x01 => "motor blocked".into(),
        0x02 => "canceled".into(),
        0x03 => "too recent".into(),
        0x04 => "busy".into(),
        0x05 => "low motor voltage".into(),
        0x06 => "clutch failure".into(),
        0x07 => "motor power failure".into(),
        0x08 => "incomplete".into(),
        0x09 => "rejected".into(),
        0x0a => "rejected (night mode)".into(),
        0x0b => "handle not lifted".into(),
        0xe0 => "invalid code".into(),
        0xe1 => "invalid fingerprint".into(),
        0xfe => "other error".into(),
        0xff => "unknown".into(),
        other => format!("status {other:#04x}"),
    }
}

/// How many log entries there are, and what the lock logs.
#[derive(BinRead, PartialEq, Eq, Clone, Debug)]
#[br(little)]
pub struct LogEntryCount {
    #[br(map = |byte: u8| byte != 0)]
    pub logging_enabled: bool,
    /// The entries available with the start index and order asked for.
    pub count: u16,
    #[br(try)]
    pub door_sensor_enabled: Option<u8>,
    #[br(try)]
    pub door_sensor_logging_enabled: Option<u8>,
    /// Whatever follows, undecoded.
    #[br(parse_with = until_eof)]
    pub extra: Vec<u8>,
}
impl Message for LogEntryCount {
    const CMD: CommandId = CommandId::LogEntryCount;
}

/// Turns the activity log on or off.
#[derive(BinWrite, PartialEq, Eq, Clone, Debug)]
#[bw(little)]
pub struct EnableLogging {
    #[bw(map = unflag)]
    pub enabled: bool,
    pub nonce: [u8; 32],
    pub security_pin: SecurityPin,
}
impl Message for EnableLogging {
    const CMD: CommandId = CommandId::EnableLogging;
}

/// What the lock sends in reply to [`RequestLogEntries`].
#[derive(Debug)]
pub enum LogUpdate {
    Entry(LogEntry),
    Count(LogEntryCount),
    Status(Status),
}
impl Decode for LogUpdate {
    fn decode_body(cmd: CommandId, cur: &mut Cursor<&[u8]>) -> Option<BinResult<Self>> {
        LogEntry::decode_body(cmd, cur)
            .map(|r| r.map(Self::Entry))
            .or_else(|| LogEntryCount::decode_body(cmd, cur).map(|r| r.map(Self::Count)))
            .or_else(|| Status::decode_body(cmd, cur).map(|r| r.map(Self::Status)))
    }
}
