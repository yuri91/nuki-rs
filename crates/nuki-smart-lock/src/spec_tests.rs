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

//! Test vectors from the "Command usage examples" section of the
//! Nuki Smart Lock Bluetooth API specification (v2.3.1).

use crate::command::CommandId;
use crate::{Error, ErrorCode, Result};
use crate::{crc, crypto, message};

fn hex<const N: usize>(s: &str) -> [u8; N] {
    hex_vec(s).try_into().expect("wrong length")
}
fn hex_vec(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

const CL_PRIVATE: &str = "C11CFB400A3A33414E89F9E6607271C2AF076405C5407984297F1DE0E7A54B73";
const CL_PUBLIC: &str = "F7A4FE9783C4C936A777963E78BB481533208D4E7D837373BA4B945747D9BA46";
const SL_PUBLIC: &str = "DC040AFE6401550E1F7B20AB50135B80765834B9D898E6DA7129F61C62929B78";
const PAIRING_SHARED: &str = "915561587D86815B709EDD5819D8C6F2E883DA3C86F461F13B84228B84533E04";
const SESSION_SHARED: &str = "217FCB0F18CAF284E9BDEA0B94B83B8D10867ED706BFDEDBD2381F4CB3B8F730";

#[test]
fn request_public_key_encoding() {
    let req = message::RequestData {
        command: CommandId::PublicKey,
    };
    assert_eq!(message::encode(&req), hex_vec("0100030027A7"));
}

#[test]
fn public_key_decoding() {
    let payload = hex_vec(&format!("0300{SL_PUBLIC}A446"));
    let msg: message::PublicKey = message::decode(&payload).unwrap();
    assert_eq!(msg.key, hex::<32>(SL_PUBLIC));
}

#[test]
fn public_key_encoding() {
    let msg = message::PublicKey {
        key: hex(CL_PUBLIC),
    };
    assert_eq!(
        message::encode(&msg),
        hex_vec(&format!("0300{CL_PUBLIC}5694"))
    );
}

#[test]
fn shared_key_derivation() {
    let key = crypto::get_shared_key(&hex(CL_PRIVATE), &hex(SL_PUBLIC)).unwrap();
    assert_eq!(key, hex::<32>(PAIRING_SHARED));
}

#[test]
fn authorization_authenticator() {
    let nonce: [u8; 32] = hex("CC5F15190127A3B27D87160AE50D459B1530A50DD93E9D0C3DB05A6CFAA5D64A");
    let cl_public: [u8; 32] = hex(CL_PUBLIC);
    let sl_public: [u8; 32] = hex(SL_PUBLIC);
    let auth = crypto::h1(
        [&cl_public[..], &sl_public[..], &nonce[..]],
        &hex(PAIRING_SHARED),
    );
    let msg = message::AuthorizationAuthenticator {
        authenticator: auth,
    };
    assert_eq!(
        message::encode(&msg),
        hex_vec("05008D8163EF2E9F84BADE6BC3A5A5BAF613F8BF70F22C4DD7C514B8ECE932305FDBCCE5")
    );
}

#[test]
fn status_complete_decoding() {
    let msg: message::Status = message::decode(&hex_vec("0E00009DD7")).unwrap();
    assert_eq!(msg.status, message::StatusKind::Complete);
}

#[test]
fn keyturner_states_decryption() {
    // The four indications of the "Read lock state" example, concatenated.
    let payload = hex_vec(concat!(
        "90B0757CFED0243017EAF5E089F8583B9839D61B",
        "050924D2020000002700B13938B67121B6D528E7",
        "DE206B0D7C5A94587A471B33EBFB012CED8F1261",
        "135566ED756E3910B5",
    ));
    let nonce: crypto::Nonce = payload[..24].try_into().unwrap();
    assert_eq!(payload[24..28], [2, 0, 0, 0]);
    assert_eq!(payload[28..30], [0x27, 0]);
    let plain = crypto::decrypt(&payload[30..], &nonce, &hex(SESSION_SHARED)).unwrap();
    let data = crc::unwrap(&plain).unwrap();
    // auth id, command id, then the (2016-era, 15 byte) keyturner states.
    assert_eq!(data, hex_vec("020000000C00020100E0070307080F1E3C0000200A"));
}

#[test]
fn lock_action_encoding() {
    // "Perform unlock" example, step 3 (without the auth id prefix and CRC).
    let nonce = hex("57D95521BEA186B5A9244F025737924C5B7E33592D0614D5F6EF2E2F142C6D4B");
    let msg = message::LockAction {
        lock_action: message::LockActionKind::Unlock,
        app_id: 0,
        flags: 0,
        name_suffix: None,
        nonce,
    };
    let encoded = message::encode(&msg);
    assert_eq!(
        encoded[..encoded.len() - 2],
        hex_vec("0D0001000000000057D95521BEA186B5A9244F025737924C5B7E33592D0614D5F6EF2E2F142C6D4B")
    );
}

/// Appends the CRC to a hex-encoded plain message.
fn with_crc(s: &str) -> Vec<u8> {
    let mut data = hex_vec(s);
    crc::wrap(&mut data);
    data
}

#[test]
fn keyturner_states_decoding() {
    // Not from the spec: its example predates the fields after the timezone.
    let payload = with_crc(concat!(
        "0C00",           // command
        "020300",         // door mode, unlocked, system trigger
        "E0070307080F1E", // 2016-03-07 08:15:30
        "3C00",           // UTC+60
        "C9",             // battery: critical, not charging, 100%
        "050001020002",   // config count, lock'n'go, last action/trigger/status, door closed
        "0102",           // night mode active, accessory battery state
        "0BC400",         // undecoded
    ));
    let msg: message::KeyturnerStates = message::decode(&payload).unwrap();
    assert_eq!(msg.nuki_state, message::NukiState::DoorMode);
    assert_eq!(msg.lock_state, message::LockState::Unlocked);
    assert_eq!(msg.trigger, message::Trigger::System);
    assert_eq!(msg.current_time.to_string(), "2016-03-07 08:15:30");
    assert_eq!(msg.timezone_offset, 60);
    assert!(msg.battery_critical);
    assert!(!msg.battery_charging);
    assert_eq!(msg.battery_percentage, 100);
    assert_eq!(msg.config_update_count, 5);
    assert_eq!(msg.last_lock_action, 1);
    assert_eq!(msg.last_lock_action_trigger, message::Trigger::Button);
    assert_eq!(msg.door_sensor_state, message::DoorSensorState::DoorClosed);
    assert_eq!(msg.nightmode_active, Some(1));
    assert_eq!(msg.accessory_battery_state, Some(2));
    assert_eq!(msg.extra, [0x0b, 0xc4, 0x00]);
}

/// A keyturner states message up to the door sensor state, plus `tail`.
fn keyturner_states(door_sensor: &str, tail: &str) -> Result<message::KeyturnerStates> {
    let core = "0C00020300E0070307080F1E3C00C90500010200";
    message::decode(&with_crc(&format!("{core}{door_sensor}{tail}")))
}

#[test]
fn keyturner_states_lengths() {
    // Older firmware stops right after the door sensor state.
    let msg = keyturner_states("02", "").unwrap();
    assert_eq!(msg.nightmode_active, None);
    assert_eq!(msg.accessory_battery_state, None);
    assert!(msg.extra.is_empty());
    // A Smart Lock 3.0 with firmware 3.9.5 sends seven trailing bytes.
    let msg = keyturner_states("02", "00040000000073").unwrap();
    assert_eq!(msg.nightmode_active, Some(0));
    assert_eq!(msg.accessory_battery_state, Some(4));
    assert_eq!(msg.extra, [0, 0, 0, 0, 0x73]);
}

#[test]
fn door_sensor_states() {
    use message::DoorSensorState::*;
    for (raw, state) in [
        ("03", DoorOpened),
        ("10", Uncalibrated),
        ("F0", Tampered),
        ("FF", Unknown),
    ] {
        assert_eq!(keyturner_states(raw, "").unwrap().door_sensor_state, state);
    }
    assert!(keyturner_states("77", "").is_err());
}

#[test]
fn decoding_errors() {
    let err = |s: &str| message::decode::<message::Status>(&with_crc(s)).unwrap_err();
    // K_ERROR_BAD_NONCE reported for a Lock Action
    let rejected = err("1200220D00");
    assert!(matches!(
        rejected,
        Error::Rejected {
            code: ErrorCode::BadNonce,
            command: CommandId::LockAction
        }
    ));
    assert_eq!(
        rejected.to_string(),
        "the Smart Lock rejected LockAction: the nonce is wrong or was already used (0x22)"
    );
    // A code that is not in the specification is preserved.
    assert!(matches!(
        err("12007B0D00"),
        Error::Rejected {
            code: ErrorCode::Other(0x7b),
            ..
        }
    ));
    assert!(matches!(
        err("0400"),
        Error::UnexpectedCommand(CommandId::Challenge)
    ));
    assert!(matches!(
        err("0E000001"),
        Error::Length {
            expected: 3,
            received: 4
        }
    ));
    assert!(matches!(err("FF7F00"), Error::UnknownCommand(0x7fff)));
    assert_eq!(err("FF7F00").to_string(), "unknown command 0x7fff");
    // An invalid field value and a missing field; binrw's error is the source.
    for invalid in ["0E0007", "0E00"] {
        let err = err(invalid);
        assert!(matches!(
            err,
            Error::InvalidMessage {
                command: CommandId::Status,
                ..
            }
        ));
        assert!(std::error::Error::source(&err).is_some());
    }
    assert_eq!(
        err("0E0007").to_string(),
        "invalid Status message: [0e, 00, 07]"
    );
    // A wrong CRC.
    let err = message::decode::<message::Status>(&hex_vec("0E00000000")).unwrap_err();
    assert!(matches!(
        err,
        Error::Crc {
            computed: 0xd79d,
            found: 0
        }
    ));
}

// "Authorize App" example, steps 16-21.
const NONCE_A: &str = "A72AE5BB4726C60FBB1AA28297081DCE45F76731711E39AC2B5FF9ACBDF03844";
const AUTH_ID_MSG: &str = concat!(
    "07006156B043406A20B4FCEF7E0684F4BDF4950420DD87FE855DB76306819A5B0C",
    "BAE05C34000177383DA0D13BD22354671DE3C7DF4FD3E6BD6162D21E61A313FF0",
    "43AAD58C68652E338A4BF9FC7D99857B0DB85A3A9EA4C",
);

fn verify_authorization_id(msg: &message::AuthorizationId, nonce_a: &[u8; 32]) -> Result<()> {
    crypto::verify_h1(
        [
            &msg.auth_id.to_le_bytes()[..],
            &msg.uuid[..],
            &msg.nonce[..],
            &nonce_a[..],
        ],
        &hex(PAIRING_SHARED),
        &msg.authenticator,
    )
}

#[test]
fn authorization_id_authenticator() {
    let mut msg: message::AuthorizationId = message::decode(&hex_vec(AUTH_ID_MSG)).unwrap();
    verify_authorization_id(&msg, &hex(NONCE_A)).unwrap();
    // A different client nonce or a tampered message must be rejected.
    assert!(verify_authorization_id(&msg, &[0; 32]).is_err());
    msg.auth_id += 1;
    assert!(verify_authorization_id(&msg, &hex(NONCE_A)).is_err());
}

#[test]
fn authorization_id_confirmation_encoding() {
    let msg: message::AuthorizationId = message::decode(&hex_vec(AUTH_ID_MSG)).unwrap();
    let authenticator = crypto::h1(
        [&msg.auth_id.to_le_bytes()[..], &msg.nonce[..]],
        &hex(PAIRING_SHARED),
    );
    let req = message::AuthorizationIdConfirmation {
        authenticator,
        auth_id: msg.auth_id,
    };
    assert_eq!(
        message::encode(&req),
        hex_vec("1E00D36427B554B2394AA96F99F524B189E0A312B65226E929B7E7C76F4D4D197072E05C34007BF4")
    );
}

const KEYTURNER_STATES_CHUNKS: [&str; 4] = [
    "90B0757CFED0243017EAF5E089F8583B9839D61B",
    "050924D2020000002700B13938B67121B6D528E7",
    "DE206B0D7C5A94587A471B33EBFB012CED8F1261",
    "135566ED756E3910B5",
];

#[test]
fn encrypted_reassembly() {
    // The indications of the "Read lock state" example, as they arrive.
    let mut buf = Vec::new();
    let mut complete = Vec::new();
    for chunk in KEYTURNER_STATES_CHUNKS {
        buf.extend(hex_vec(chunk));
        complete.push(message::encrypted_complete(&buf).unwrap());
    }
    assert_eq!(complete, [false, false, false, true]);
    buf.push(0);
    assert!(message::encrypted_complete(&buf).is_err());
}

#[test]
fn plain_reassembly() {
    // The lock's public key, split the way a 20 byte MTU would.
    let payload = hex_vec(&format!("0300{SL_PUBLIC}A446"));
    let mut buf = Vec::new();
    let mut complete = Vec::new();
    for chunk in payload.chunks(20) {
        buf.extend(chunk);
        complete.push(message::plain_complete(&buf).unwrap());
    }
    assert_eq!(complete, [false, true]);
    // One byte too many.
    buf.push(0);
    assert!(message::plain_complete(&buf).is_err());

    // Too short to tell, then the 5 byte Status COMPLETE and a 7 byte error report.
    assert!(!message::plain_complete(&[0x0E]).unwrap());
    assert!(message::plain_complete(&hex_vec("0E00009DD7")).unwrap());
    assert!(message::plain_complete(&with_crc("1200100300")).unwrap());
    // The 88 byte Authorization-ID from the pairing example.
    let auth_id = hex_vec(AUTH_ID_MSG);
    assert!(!message::plain_complete(&auth_id[..80]).unwrap());
    assert!(message::plain_complete(&auth_id).unwrap());
    // Commands the lock never sends unencrypted, and unknown ones.
    assert!(message::plain_complete(&hex_vec("0C00")).is_err());
    assert!(message::plain_complete(&hex_vec("FF7F")).is_err());
}

#[test]
fn decrypt_checks_auth_id() {
    let payload = hex_vec(&KEYTURNER_STATES_CHUNKS.concat());
    let err = message::decrypt::<message::KeyturnerStates>(&payload, 3, &hex(SESSION_SHARED))
        .unwrap_err();
    assert!(matches!(
        err,
        Error::AuthId {
            expected: 3,
            found: 2
        }
    ));
}

#[test]
fn lock_action_updates() {
    use message::LockActionUpdate;
    let decode = |s: &str| message::decode::<LockActionUpdate>(&with_crc(s));
    // "Perform unlock" example, steps 4 and 7.
    let Ok(LockActionUpdate::Status(status)) = decode("0E0001") else {
        panic!("expected a status");
    };
    assert_eq!(status.status, message::StatusKind::Accepted);
    let Ok(LockActionUpdate::Status(status)) = decode("0E0000") else {
        panic!("expected a status");
    };
    assert_eq!(status.status, message::StatusKind::Complete);
    let Ok(LockActionUpdate::States(states)) = decode("0C00020200E0070307080F1E3C00C9050001020002")
    else {
        panic!("expected keyturner states");
    };
    assert_eq!(states.lock_state, message::LockState::Unlocking);
    assert!(matches!(
        decode("1200220D00").unwrap_err(),
        Error::Rejected {
            code: ErrorCode::BadNonce,
            command: CommandId::LockAction
        }
    ));
    assert!(matches!(
        decode("0400").unwrap_err(),
        Error::UnexpectedCommand(CommandId::Challenge)
    ));
}

#[test]
fn short_input_is_an_error() {
    assert!(crc::unwrap(&[]).is_err());
    assert!(crc::unwrap(&[1]).is_err());
    assert!(crypto::decrypt(&[0; 15], &[0; 24], &hex(SESSION_SHARED)).is_err());
    assert!(message::decode::<message::Status>(&[]).is_err());
    assert!(message::decrypt::<message::Status>(&[0; 10], 2, &hex(SESSION_SHARED)).is_err());
}

/// A `Config` as a Smart Lock 2.0 would send it, up to the timezone id.
const CONFIG: &str = concat!(
    "1500",
    "FC0E5F2E",
    "46726F6E7420646F6F7200000000000000000000000000000000000000000000",
    "0000F041",
    "000020C1",
    "00",
    "01",
    "01",
    "00",
    "03",
    "E0070307080F1E",
    "3C00",
    "01",
    "00",
    "010203",
    "00",
    "00",
    "00",
    "030905",
    "0002",
    "02",
    "2500",
);

#[test]
fn config_decoding() {
    let msg: message::Config = message::decode(&with_crc(CONFIG)).unwrap();
    assert_eq!(msg.nuki_id, 0x2E5F0EFC);
    assert_eq!(msg.name, "Front door");
    assert_eq!((msg.latitude, msg.longitude), (30.0, -10.0));
    assert!(!msg.auto_unlatch && msg.pairing_enabled && msg.button_enabled);
    assert_eq!(msg.led_brightness, 3);
    assert_eq!(msg.current_time.to_string(), "2016-03-07 08:15:30");
    assert_eq!(msg.timezone_offset, 60);
    assert_eq!(msg.dst_mode, message::DstMode::European);
    assert_eq!(msg.fob_action_3, message::FobAction::LockNGo);
    assert_eq!(msg.firmware_version, [3, 9, 5]);
    assert_eq!(msg.homekit_status, message::HomeKitStatus::Enabled);
    assert_eq!(msg.timezone_id, 37);
    assert_eq!(msg.device_type, None);
    assert!(msg.extra.is_empty());

    // Later generations append fields.
    let msg: message::Config = message::decode(&with_crc(&format!("{CONFIG}04010000AA"))).unwrap();
    assert_eq!(msg.device_type, Some(4));
    assert_eq!(msg.capabilities, Some(1));
    assert_eq!(msg.matter_status, Some(0));
    assert_eq!(msg.extra, [0xAA]);
}

/// An `AdvancedConfig` as the first generations would send it.
const ADVANCED_CONFIG: &str = concat!(
    "3700", "6801", "0A00", "F6FF", "0000", "0000", "14", "01", "05", "00", "02", "01", "03",
    "2C01", "00", "01", "1600", "071E", "01", "00", "00", "01",
);

#[test]
fn advanced_config_decoding() {
    let msg: message::AdvancedConfig = message::decode(&with_crc(ADVANCED_CONFIG)).unwrap();
    assert_eq!(msg.total_degrees, 360);
    let msg = msg.settings;
    assert_eq!(msg.locked_position_offset_degrees, -10);
    assert_eq!(msg.lock_n_go_timeout, 20);
    assert_eq!(
        msg.double_button_press_action,
        message::ButtonAction::LockNGo
    );
    assert_eq!(msg.battery_type, message::BatteryType::Lithium);
    assert_eq!(msg.auto_lock_timeout, 300);
    assert_eq!(msg.nightmode_start_time, [22, 0]);
    assert_eq!(msg.nightmode_end_time, [7, 30]);
    assert!(msg.auto_lock_enabled);
    assert_eq!(msg.immediate_auto_lock_enabled, None);

    let msg: message::AdvancedConfig =
        message::decode(&with_crc(&format!("{ADVANCED_CONFIG}FF01"))).unwrap();
    let msg = msg.settings;
    assert_eq!(msg.immediate_auto_lock_enabled, Some(0xff));
    assert_eq!(msg.auto_update_enabled, Some(1));
    assert_eq!(msg.motor_speed, None);
}

/// Unchanged settings go back to the lock byte for byte, whatever fields its
/// generation has, including ones this library does not know.
#[test]
fn set_advanced_config_round_trip() {
    for tail in ["", "FF", "FF01", "FF010001", "FF010001AABB"] {
        let received = format!("{ADVANCED_CONFIG}{tail}");
        let config: message::AdvancedConfig = message::decode(&with_crc(&received)).unwrap();
        let nonce = hex::<32>(NONCE_A);
        let sent = message::encode(&message::SetAdvancedConfig {
            settings: config.settings,
            nonce,
            security_pin: message::SecurityPin(1234),
        });
        // The same without the command identifier and the total degrees.
        let settings = hex_vec(&received[8..]);
        let expected = with_crc(&format!("3500{}{NONCE_A}D204", &received[8..]));
        assert_eq!(sent.len(), 2 + settings.len() + 32 + 2 + 2);
        assert_eq!(sent, expected, "{tail}");
    }
}

#[test]
fn set_advanced_config_changes() {
    let config: message::AdvancedConfig = message::decode(&with_crc(ADVANCED_CONFIG)).unwrap();
    let mut settings = config.settings;
    settings.battery_type = message::BatteryType::Accumulators;
    settings.nightmode_enabled = false;
    let sent = message::encode(&message::SetAdvancedConfig {
        settings,
        nonce: [0; 32],
        security_pin: message::SecurityPin(0),
    });
    // Command identifier, four offsets and three bytes come before.
    assert_eq!(sent[2 + 8 + 3..][..2], [0x00, 0x01]);
    assert_eq!(sent[2 + 8 + 9], 0x00);
}

#[test]
fn battery_report_decoding() {
    // As sent by a Smart Lock 3.0 (firmware 3.9.5).
    let msg: message::BatteryReport =
        message::decode(&with_crc("1100101882159003AB15110E97001248089803")).unwrap();
    assert_eq!(msg.battery_drain, 6160);
    assert_eq!(msg.battery_voltage, 5506);
    assert!(!msg.battery_critical && !msg.battery_charging);
    assert_eq!(msg.battery_percentage, 72);
    assert_eq!(msg.lock_action, 3);
    assert_eq!(msg.start_voltage, 5547);
    assert_eq!(msg.lowest_voltage, 3601);
    assert_eq!(msg.lock_distance, 151);
    assert_eq!(msg.start_temperature, 18);
    assert_eq!(msg.max_turn_current, 2120);
    assert_eq!(msg.battery_resistance, 920);
}

#[test]
fn request_config_encoding() {
    let nonce = hex::<32>(NONCE_A);
    let buf = message::encode(&message::RequestConfig { nonce });
    assert_eq!(buf[..2], [0x14, 0x00]);
    assert_eq!(buf[2..34], nonce);
    assert_eq!(buf.len(), 2 + 32 + 2);
}

#[test]
fn verify_security_pin_encoding() {
    let nonce = hex::<32>(NONCE_A);
    let buf = message::encode(&message::VerifySecurityPin {
        nonce,
        security_pin: message::SecurityPin(1234),
    });
    assert_eq!(buf[..2], [0x20, 0x00]);
    assert_eq!(buf[2..34], nonce);
    assert_eq!(buf[34..36], [0xD2, 0x04]);
    assert_eq!(buf.len(), 2 + 32 + 2 + 2);
}

/// Unchanged settings go back to the lock as they came, without the fields
/// that cannot be set.
#[test]
fn set_config_round_trip() {
    let config: message::Config = message::decode(&with_crc(CONFIG)).unwrap();
    let sent = message::encode(&message::SetConfig {
        settings: config.settings(),
        nonce: hex::<32>(NONCE_A),
        security_pin: message::SecurityPin(1234),
    });
    let expected = format!(
        "1300{}{}{}{}{NONCE_A}D204",
        &CONFIG[12..102],  // Name to LED brightness.
        &CONFIG[116..122], // Timezone offset and DST mode.
        &CONFIG[124..134], // Fob actions to advertising mode.
        &CONFIG[148..152], // Timezone id.
    );
    assert_eq!(sent, with_crc(&expected));
}

#[test]
fn set_config_name() {
    let config: message::Config = message::decode(&with_crc(CONFIG)).unwrap();
    let encode = |name: &str| {
        let mut settings = config.settings();
        settings.name = name.to_owned();
        message::encode(&message::SetConfig {
            settings,
            nonce: [0; 32],
            security_pin: message::SecurityPin(0),
        })
    };
    let sent = encode("Back");
    assert_eq!(sent[2..6], *b"Back");
    assert_eq!(sent[6..34], [0; 28]);
    // A name that is too long is cut without splitting a character.
    let sent = encode(&format!("{}\u{e8}", "x".repeat(31)));
    assert_eq!(sent[2..33], [b'x'; 31]);
    assert_eq!(sent[33], 0);
}

/// An `AuthorizationEntry` for an app named "Jane", without the time limit.
const AUTHORIZATION_ENTRY: &str = concat!(
    "0A00",
    "6C5D3400",
    "00",
    "4A616E6500000000000000000000000000000000000000000000000000000000",
    "01",
    "00",
    "E0070307080F1E",
    "E80705110C0000",
    "2A00",
);
const TIME_LIMIT: &str = "E8070101000000E807061E173B3B7C08001200";

#[test]
fn authorization_entry_decoding() {
    // Without a limit a Smart Lock 3.0 still sends its fields, zeroed.
    let msg: message::AuthorizationEntry = message::decode(&with_crc(&format!(
        "{AUTHORIZATION_ENTRY}00{}",
        "00".repeat(19)
    )))
    .unwrap();
    assert_eq!(msg.auth_id, 3431788);
    assert_eq!(msg.id_type, message::IdType::App);
    assert_eq!(msg.name, "Jane");
    assert!(msg.enabled && !msg.remote_allowed);
    assert_eq!(msg.date_created.to_string(), "2016-03-07 08:15:30");
    assert_eq!(msg.date_last_active.to_string(), "2024-05-17 12:00:00");
    assert_eq!(msg.lock_count, 42);
    assert_eq!(msg.time_limit, None);

    let msg: message::AuthorizationEntry =
        message::decode(&with_crc(&format!("{AUTHORIZATION_ENTRY}01{TIME_LIMIT}"))).unwrap();
    let limit = msg.time_limit.unwrap();
    assert_eq!(limit.allowed_from.to_string(), "2024-01-01 00:00:00");
    assert_eq!(limit.allowed_until.to_string(), "2024-06-30 23:59:59");
    assert_eq!(limit.allowed_weekdays, 0x7C);
    assert_eq!(limit.allowed_from_time, [8, 0]);
    assert_eq!(limit.allowed_until_time, [18, 0]);

    // The flag decides, whatever the fields hold.
    let msg: message::AuthorizationEntry =
        message::decode(&with_crc(&format!("{AUTHORIZATION_ENTRY}00{TIME_LIMIT}"))).unwrap();
    assert_eq!(msg.time_limit, None);

    // As the specification has it: nothing after an unset flag.
    let msg: message::AuthorizationEntry =
        message::decode(&with_crc(&format!("{AUTHORIZATION_ENTRY}00"))).unwrap();
    assert_eq!(msg.time_limit, None);
}

#[test]
fn security_pin_is_not_logged() {
    let msg = message::VerifySecurityPin {
        nonce: [0; 32],
        security_pin: message::SecurityPin(1234),
    };
    assert!(!format!("{msg:?}").contains("1234"));
}

#[test]
fn authorization_updates() {
    use message::AuthorizationUpdate as Update;
    let entry = with_crc(&format!("{AUTHORIZATION_ENTRY}00"));
    assert!(matches!(message::decode(&entry), Ok(Update::Entry(e)) if e.name == "Jane"));
    assert!(matches!(
        message::decode(&with_crc("27000300")),
        Ok(Update::Count(message::AuthorizationEntryCount { count: 3 }))
    ));
    assert!(matches!(
        message::decode(&with_crc("0E0000")),
        Ok(Update::Status(_))
    ));
    assert!(matches!(
        message::decode::<Update>(&with_crc("1200210900")),
        Err(Error::Rejected {
            code: ErrorCode::BadPin,
            command: CommandId::RequestAuthorizationEntries,
        })
    ));
}

#[test]
fn update_authorization_entry_encoding() {
    let encode = |entry: &str| {
        let entry: message::AuthorizationEntry = message::decode(&with_crc(entry)).unwrap();
        message::encode(&message::UpdateAuthorizationEntry {
            settings: entry.settings(),
            nonce: hex::<32>(NONCE_A),
            security_pin: message::SecurityPin(1234),
        })
    };
    // Id, name and the two flags, without the id type that sits among them.
    let head = format!(
        "2500{}{}",
        &AUTHORIZATION_ENTRY[4..12],
        &AUTHORIZATION_ENTRY[14..82]
    );
    // Without a limit its fields are still there, zeroed.
    assert_eq!(
        encode(&format!("{AUTHORIZATION_ENTRY}00")),
        with_crc(&format!("{head}00{}{NONCE_A}D204", "00".repeat(19)))
    );
    assert_eq!(
        encode(&format!("{AUTHORIZATION_ENTRY}01{TIME_LIMIT}")),
        with_crc(&format!("{head}01{TIME_LIMIT}{NONCE_A}D204"))
    );
}

#[test]
fn remove_authorization_entry_encoding() {
    let sent = message::encode(&message::RemoveAuthorizationEntry {
        auth_id: 3431788,
        nonce: hex::<32>(NONCE_A),
        security_pin: message::SecurityPin(1234),
    });
    assert_eq!(sent, with_crc(&format!("08006C5D3400{NONCE_A}D204")));
}

/// A `LogEntry` for user "Jane", up to the kind of entry.
const LOG_ENTRY: &str = concat!(
    "3200",
    "2A000000",
    "E80705110C0000",
    "6C5D3400",
    "4A616E6500000000000000000000000000000000000000000000000000000000",
);

#[test]
fn log_entry_decoding() {
    let decode = |tail: &str| {
        message::decode::<message::LogEntry>(&with_crc(&format!("{LOG_ENTRY}{tail}"))).unwrap()
    };
    let msg = decode("0201000000");
    assert_eq!(msg.index, 42);
    assert_eq!(msg.timestamp.to_string(), "2024-05-17 12:00:00");
    assert_eq!(msg.auth_id, 3431788);
    assert_eq!(msg.name, "Jane");
    assert_eq!((msg.kind, msg.data.as_slice()), (2, &[1, 0, 0, 0][..]));
    assert_eq!(msg.description(), "unlock (system): success");

    assert_eq!(
        decode("0202020001").description(),
        "lock (button): motor blocked"
    );
    assert_eq!(
        decode("0303010000").description(),
        "calibration, unlatch (manual): success"
    );
    // As a Smart Lock 3.0 sends it, with a fifth byte.
    assert_eq!(
        decode("020301000000").description(),
        "unlatch (manual): success"
    );
    assert_eq!(decode("0101").description(), "logging enabled");
    assert_eq!(decode("0600").description(), "door opened");
    // As a Smart Lock 3.0 sends it, with four more bytes.
    assert_eq!(decode("0601B3960020").description(), "door closed");
    assert_eq!(
        decode("050100E00700").description(),
        "keypad unlock (source 0, code 7): invalid code"
    );
    // What is not known is shown as it is.
    assert_eq!(
        decode("029001FF42").description(),
        "action 0x90 (manual): status 0x42"
    );
    assert_eq!(decode("630102").description(), "kind 0x63, data [01, 02]");
    assert_eq!(decode("0201").description(), "kind 0x02, data [01]");
}

#[test]
fn log_updates() {
    use message::LogUpdate as Update;
    let entry = with_crc(&format!("{LOG_ENTRY}0201000000"));
    assert!(matches!(message::decode(&entry), Ok(Update::Entry(e)) if e.index == 42));
    let Ok(Update::Count(count)) = message::decode(&with_crc("330001E8030000")) else {
        panic!("not a count");
    };
    assert!(count.logging_enabled);
    assert_eq!(count.count, 1000);
    assert_eq!(count.door_sensor_logging_enabled, Some(0));
    // Older locks stop at the count.
    assert!(matches!(
        message::decode(&with_crc("330001E803")),
        Ok(Update::Count(_))
    ));
    assert!(matches!(
        message::decode(&with_crc("0E0000")),
        Ok(Update::Status(_))
    ));
}

#[test]
fn request_log_entries_encoding() {
    let sent = message::encode(&message::RequestLogEntries {
        start_index: 0,
        count: 20,
        sort_order: message::SortOrder::Descending,
        total_count: false,
        nonce: hex::<32>(NONCE_A),
        security_pin: message::SecurityPin(1234),
    });
    assert_eq!(
        sent,
        with_crc(&format!("31000000000014000100{NONCE_A}D204"))
    );
}
