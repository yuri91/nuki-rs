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

use crc::{Crc, CRC_16_IBM_3740};

// CRC-16/CCITT-FALSE: polynomial 0x1021, initial value 0xFFFF.
const CRC16: Crc<u16> = Crc::<u16>::new(&CRC_16_IBM_3740);

pub fn unwrap(payload: &[u8]) -> anyhow::Result<&[u8]> {
        let (data, crc) = payload.split_at(payload.len()-2);
        let crc = u16::from_le_bytes([crc[0], crc[1]]);
        let crc_check = CRC16.checksum(data);
        if crc != crc_check {
                Err(anyhow::anyhow!("Wrong crc! computed: {:x}, found: {:x}", crc_check, crc))
        } else {
                Ok(data)
        }
}
pub fn wrap(data: &mut Vec<u8>) {
        let crc_value = CRC16.checksum(data);
        data.extend_from_slice(&crc_value.to_le_bytes());
}
