/* Nuki-rs: Control a Nuki Smart Lock with the Bluetooth API in Rust.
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

use anyhow::Context;
use dryoc::classic::crypto_box::{crypto_box_beforenm, crypto_box_keypair};
use dryoc::classic::crypto_secretbox::{
    crypto_secretbox_easy, crypto_secretbox_keygen, crypto_secretbox_open_easy,
};
use dryoc::constants::CRYPTO_SECRETBOX_MACBYTES;
use dryoc::hmac::HmacSha256;
use dryoc::types::NewByteArray;

pub use dryoc::classic::crypto_box::{PublicKey, SecretKey};
pub use dryoc::classic::crypto_secretbox::{Key, Nonce};

pub fn gen_key() -> Key {
    crypto_secretbox_keygen()
}

pub fn gen_nonce() -> Nonce {
    Nonce::generate()
}

pub fn gen_keypair() -> (PublicKey, SecretKey) {
    crypto_box_keypair()
}

fn h1_state<'a>(data: impl IntoIterator<Item = &'a [u8]>, key: &Key) -> HmacSha256 {
    let mut hmac = HmacSha256::new(key);
    for d in data {
        hmac.update(d);
    }
    hmac
}

pub fn h1<'a>(data: impl IntoIterator<Item = &'a [u8]>, key: &Key) -> [u8; 32] {
    h1_state(data, key).finalize()
}

/// Checks, in constant time, that `authenticator` is the `h1` of `data`.
pub fn verify_h1<'a>(
    data: impl IntoIterator<Item = &'a [u8]>,
    key: &Key,
    authenticator: &[u8; 32],
) -> anyhow::Result<()> {
    h1_state(data, key)
        .verify(authenticator)
        .map_err(|_| anyhow::anyhow!("Authenticator mismatch"))
}

/// The spec's `kdf1(dh1(sk, pk))`: X25519 followed by HSalsa20 with a zero
/// nonce, which is exactly NaCl's `crypto_box_beforenm`.
pub fn get_shared_key(local_priv: &SecretKey, remote_pub: &PublicKey) -> anyhow::Result<Key> {
    Ok(crypto_box_beforenm(remote_pub, local_priv)?)
}

pub fn encrypt(buf: &mut Vec<u8>, message: &[u8], nonce: &Nonce, key: &Key) -> anyhow::Result<()> {
    log::debug!("encrypting: {:x?}", message);
    let start = buf.len();
    buf.resize(start + message.len() + CRYPTO_SECRETBOX_MACBYTES, 0);
    let ciphertext = &mut buf[start..];
    crypto_secretbox_easy(ciphertext, message, nonce, key)?;
    log::debug!("encrypted: {:?}", ciphertext);
    Ok(())
}

pub fn decrypt(ciphertext: &[u8], nonce: &Nonce, key: &Key) -> anyhow::Result<Vec<u8>> {
    log::debug!("decrypting: {:x?}", ciphertext);
    let len = ciphertext
        .len()
        .checked_sub(CRYPTO_SECRETBOX_MACBYTES)
        .context("Ciphertext too short to hold a MAC")?;
    let mut msg = vec![0; len];
    crypto_secretbox_open_easy(&mut msg, ciphertext, nonce, key)?;
    log::debug!("decrypted: {:x?}", msg);
    Ok(msg)
}
