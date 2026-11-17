//! Test vectors from the "Command usage examples" section of the
//! Nuki Smart Lock Bluetooth API specification (v2.3.1).

use crate::command::CommandId;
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
    let req = message::RequestData::new(CommandId::PublicKey);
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
    let msg = message::PublicKey::new(hex(CL_PUBLIC));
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
    let msg = message::AuthorizationAuthenticator::new(&auth);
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
