//! The printable recovery key. Each line has its own checksum so a transcription error can
//! be located before attempting authentication.

use crate::error::{ErrorKind, Result, VaultError};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const DOMAIN: &[u8] = b"CIPHER-VAULT/recovery-key/v1";

pub(crate) struct Prepared {
    pub id: String,
    pub slot_id: String,
    pub key: Zeroizing<[u8; 32]>,
    pub expected_current_slot: Option<String>,
    pub date: String,
}

pub struct RecoveryKit {
    pub key_id: String,
    pub date: String,
    pub lines: Zeroizing<[String; 4]>,
}

pub(crate) fn short_id(slot_id: &str) -> String {
    slot_id[..8].to_ascii_uppercase()
}

fn checksum(line: u8, bytes: &[u8]) -> u16 {
    let mut hash = Sha256::new();
    hash.update(DOMAIN);
    hash.update([line]);
    hash.update(bytes);
    let digest = Zeroizing::new(<[u8; 32]>::from(hash.finalize()));
    u16::from_be_bytes([digest[0], digest[1]]) >> 5
}

pub fn format_lines(key: &[u8; 32]) -> Zeroizing<[String; 4]> {
    let mut lines = Zeroizing::new(std::array::from_fn(|_| String::with_capacity(17)));
    for (index, (bytes, line)) in key.chunks_exact(8).zip(lines.iter_mut()).enumerate() {
        let mut block = Zeroizing::new([0; 8]);
        block.copy_from_slice(bytes);
        let bits = Zeroizing::new((u128::from(u64::from_be_bytes(*block)) << 11) | u128::from(checksum(index as u8 + 1, bytes)));
        for symbol in 0..15 {
            if symbol == 5 || symbol == 10 {
                line.push('-');
            }
            line.push(char::from(ALPHABET[((*bits >> (70 - 5 * symbol)) & 31) as usize]));
        }
    }
    lines
}

fn whitespace(byte: u8) -> bool {
    byte.is_ascii_whitespace() || byte == b'\x0b'
}

fn without_label(line: &[u8]) -> &[u8] {
    fn trim_start(bytes: &[u8]) -> &[u8] {
        &bytes[bytes.iter().position(|&byte| !whitespace(byte)).unwrap_or(bytes.len())..]
    }
    let start = trim_start(line);
    if let [b'1'..=b'4', rest @ ..] = start {
        let rest = trim_start(rest);
        if let [b':' | b'.', rest @ ..] = rest {
            return rest;
        }
    }
    line
}

pub(crate) fn format_invalid() -> VaultError {
    VaultError::bad_request(ErrorKind::RecoveryKeyFormatInvalid)
}

pub fn parse(text: &str) -> Result<Zeroizing<[u8; 32]>> {
    if text.len() > 1024 {
        return Err(format_invalid());
    }
    let mut symbols = Zeroizing::new(Vec::with_capacity(60));
    for line in text.as_bytes().split(|byte| *byte == b'\n') {
        for &byte in without_label(line) {
            if whitespace(byte) || byte == b'-' {
                continue;
            }
            let canonical = match byte.to_ascii_uppercase() {
                b'O' => b'0',
                b'I' | b'L' => b'1',
                other => other,
            };
            let symbol = ALPHABET.iter().position(|&letter| canonical == letter).ok_or_else(format_invalid)?;
            if symbols.len() == 60 {
                return Err(format_invalid());
            }
            symbols.push(symbol as u8);
        }
    }
    if symbols.len() != 60 {
        return Err(format_invalid());
    }
    let mut key = Zeroizing::new([0; 32]);
    for (index, (symbols, bytes)) in symbols.chunks_exact(15).zip(key.chunks_exact_mut(8)).enumerate() {
        let mut bits = Zeroizing::new(0u128);
        for &symbol in symbols {
            *bits = (*bits << 5) | u128::from(symbol);
        }
        let block = Zeroizing::new(((*bits >> 11) as u64).to_be_bytes());
        bytes.copy_from_slice(block.as_ref());
        let line = index + 1;
        if u128::from(checksum(line as u8, bytes)) != *bits & 2047 {
            return Err(VaultError::bad_request(ErrorKind::RecoveryKeyLineInvalid { line }));
        }
    }
    Ok(key)
}

pub(crate) fn same_key(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    // Keep the comparison running over all bytes even when an earlier byte differed.
    let mut difference = Zeroizing::new(0u8);
    for (&left, &right) in left.iter().zip(right) {
        *difference |= std::hint::black_box(left ^ right);
    }
    *difference == 0
}
