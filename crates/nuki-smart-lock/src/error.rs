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

use crate::command::CommandId;
use crate::message::StatusKind;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    // The Bluetooth connection
    #[error("Bluetooth error")]
    Bluetooth(#[from] btleplug::Error),
    #[error("no Bluetooth adapter found")]
    NoAdapter,
    #[error("the Smart Lock was not found")]
    NotFound,
    #[error("could not connect to the Smart Lock in time")]
    ConnectTimeout,
    #[error("cannot mark the Smart Lock as trusted: {0}")]
    Trust(String),
    #[error("the device has no {0} characteristic")]
    MissingCharacteristic(&'static str),
    #[error("the connection was closed")]
    Disconnected,

    // What the Smart Lock answered
    /// The Smart Lock refused `command` with an Error Report.
    #[error("the Smart Lock rejected {command}: {code}")]
    Rejected { code: ErrorCode, command: CommandId },
    #[error("unexpected status {0:?}")]
    UnexpectedStatus(StatusKind),
    #[error("unexpected {0} message")]
    UnexpectedCommand(CommandId),
    #[error("the Smart Lock failed to authenticate itself")]
    BadAuthenticator,

    // Malformed messages
    #[error("unknown command {0:#06x}")]
    UnknownCommand(u16),
    #[error("invalid {command} message: {data:02x?}")]
    InvalidMessage {
        command: CommandId,
        data: Vec<u8>,
        source: binrw::Error,
    },
    #[error("message truncated")]
    Truncated,
    #[error("wrong message length: expected {expected} bytes, received {received}")]
    Length { expected: usize, received: usize },
    #[error("wrong CRC: computed {computed:#06x}, found {found:#06x}")]
    Crc { computed: u16, found: u16 },
    #[error("message for authorization id {found}, expected {expected}")]
    AuthId { expected: u32, found: u32 },
    /// Key agreement, encryption or decryption failed.
    #[error("cryptographic failure")]
    Crypto(#[from] dryoc::Error),
}

macro_rules! error_codes {
    ($($code:literal => $name:ident, $description:literal;)*) => {
        /// The reason given by the Smart Lock in an Error Report.
        #[derive(Copy, Clone, PartialEq, Eq, Debug)]
        #[non_exhaustive]
        pub enum ErrorCode {
            $(#[doc = $description] $name,)*
            /// A code this implementation does not know.
            Other(u8),
        }
        impl ErrorCode {
            /// The code as sent by the Smart Lock.
            pub fn code(self) -> u8 {
                match self {
                    $(Self::$name => $code,)*
                    Self::Other(code) => code,
                }
            }
            fn description(self) -> &'static str {
                match self {
                    $(Self::$name => $description,)*
                    Self::Other(_) => "unknown error code",
                }
            }
        }
        impl From<u8> for ErrorCode {
            fn from(code: u8) -> Self {
                match code {
                    $($code => Self::$name,)*
                    code => Self::Other(code),
                }
            }
        }
    };
}

error_codes! {
    0x10 => NotPairing, "the Smart Lock is not in pairing mode";
    0x11 => BadAuthenticator, "the authenticator does not match";
    0x12 => BadPairingParameter, "a pairing parameter is out of range";
    0x13 => MaxUser, "the maximum number of users has been reached";
    0x20 => NotAuthorized, "the authorization id is invalid or the payload could not be decrypted";
    0x21 => BadPin, "the security PIN is wrong";
    0x22 => BadNonce, "the nonce is wrong or was already used";
    0x23 => BadParameter, "a parameter is out of range";
    0x24 => InvalidAuthId, "the authorization id to delete does not exist";
    0x25 => Disabled, "the authorization id is disabled";
    0x26 => RemoteNotAllowed, "the authorization id has no remote access";
    0x27 => TimeNotAllowed, "the authorization id has no access at this time";
    0x28 => TooManyPinAttempts, "a wrong security PIN was given too often";
    0x29 => TooManyEntries, "no more entries can be stored";
    0x2A => CodeAlreadyExists, "the keypad code already exists";
    0x2B => CodeInvalid, "the keypad code is invalid";
    0x2C => CodeInvalidTimeout1, "a wrong PIN was given multiple times";
    0x2D => CodeInvalidTimeout2, "a wrong PIN was given multiple times";
    0x2E => CodeInvalidTimeout3, "a wrong PIN was given multiple times";
    0x40 => AutoUnlockTooRecent, "a lock action was executed only a short time ago";
    0x41 => PositionUnknown, "the Smart Lock is unsure about its position";
    0x42 => MotorBlocked, "the motor is blocked";
    0x43 => ClutchFailure, "the clutch failed during motor movement";
    0x44 => MotorTimeout, "the motor ran for too long without blocking";
    0x45 => Busy, "another lock action is in progress";
    0x46 => Canceled, "the user canceled the motor movement";
    0x47 => NotCalibrated, "the Smart Lock is not calibrated";
    0x48 => MotorPositionLimit, "the position database is full";
    0x49 => MotorLowVoltage, "the motor blocked because of low voltage";
    0x4A => MotorPowerFailure, "the motor draws no power";
    0x4B => ClutchPowerFailure, "the clutch draws no power";
    0x4C => VoltageTooLow, "the battery voltage is too low to calibrate";
    0x4D => FirmwareUpdateNeeded, "a firmware update is mandatory";
    0xFD => BadCrc, "the CRC of the command is invalid";
    0xFE => BadLength, "the length of the command payload is wrong";
    0xFF => Unknown, "unknown error";
}

impl std::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({:#04x})", self.description(), self.code())
    }
}
