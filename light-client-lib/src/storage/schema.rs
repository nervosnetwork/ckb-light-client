//! On-disk key/value encoding schema for the unified KV store.
//!
//! All key prefixes, legacy metadata key names, and cell/tx key codecs live
//! here so encoding and decoding share one single source of truth.

use ckb_types::{
    core::BlockNumber,
    packed::{Byte32, Script, Transaction},
    prelude::*,
};

use super::HeaderWithExtension;

pub const LAST_STATE_KEY: &str = "LAST_STATE";
pub(crate) const GENESIS_BLOCK_KEY: &str = "GENESIS_BLOCK";
pub(crate) const FILTER_SCRIPTS_KEY: &str = "FILTER_SCRIPTS";
pub(crate) const MATCHED_FILTER_BLOCKS_KEY: &str = "MATCHED_BLOCKS";
pub(crate) const MIN_FILTERED_BLOCK_NUMBER: &str = "MIN_FILTERED_NUMBER";
pub(crate) const LAST_N_HEADERS_KEY: &str = "LAST_N_HEADERS";
pub(crate) const MAX_CHECK_POINT_INDEX: &str = "MAX_CHECK_POINT_INDEX";

pub type TxIndex = u32;
pub type CpIndex = u32;
pub type OutputIndex = u32;
pub type CellIndex = u32;

/// Byte length of the cell key tail after `[prefix][script_raw][block_number:8]`:
/// `[tx_index:4][output_index:4]`.
pub(crate) const CELL_KEY_TAIL_LEN: usize = 8;
/// Byte length of the full cell key suffix `[block_number:8][tx_index:4][output_index:4]`.
pub(crate) const CELL_KEY_SUFFIX_LEN: usize = 8 + CELL_KEY_TAIL_LEN;

/// Byte length of the tx key tail after `[prefix][script_raw][block_number:8]`:
/// `[tx_index:4][io_index:4][io_type:1]`.
pub(crate) const TX_KEY_TAIL_LEN: usize = 9;
/// Byte length of the full tx key suffix `[block_number:8][tx_index:4][io_index:4][io_type:1]`.
pub(crate) const TX_KEY_SUFFIX_LEN: usize = 8 + TX_KEY_TAIL_LEN;

#[derive(Clone, Copy)]
pub enum CellType {
    Input,
    Output,
}

/// Primary KV prefix layout:
///
/// +--------------+--------------------+--------------------------+
/// | KeyPrefix::  | Key::              | Value::                  |
/// +--------------+--------------------+--------------------------+
/// | 0            | TxHash             | Transaction              |
/// | 32           | CellLockScript     | TxHash                   |
/// | 64           | CellTypeScript     | TxHash                   |
/// | 96           | TxLockScript       | TxHash                   |
/// | 128          | TxTypeScript       | TxHash                   |
/// | 160          | BlockHash          | HeaderWithExtension      |
/// | 192          | BlockNumber        | BlockHash                |
/// | 208          | CheckPointIndex    | BlockFilterHash          |
/// | 224          | Meta               | Meta                     |
/// +--------------+--------------------+--------------------------+
pub enum Key<'a> {
    TxHash(&'a Byte32),
    CellLockScript(&'a Script, BlockNumber, TxIndex, OutputIndex),
    CellTypeScript(&'a Script, BlockNumber, TxIndex, OutputIndex),
    TxLockScript(&'a Script, BlockNumber, TxIndex, CellIndex, CellType),
    TxTypeScript(&'a Script, BlockNumber, TxIndex, CellIndex, CellType),
    BlockHash(&'a Byte32),
    BlockNumber(BlockNumber),
    // The index number for check points.
    CheckPointIndex(CpIndex),
    Meta(&'a str),
}

pub enum Value<'a> {
    Transaction(BlockNumber, TxIndex, &'a Transaction),
    TxHash(&'a Byte32),
    HeaderWithExtension(&'a HeaderWithExtension),
    BlockHash(&'a Byte32),
    BlockFilterHash(&'a Byte32),
    Meta(Vec<u8>),
}

#[repr(u8)]
pub enum KeyPrefix {
    TxHash = 0,
    CellLockScript = 32,
    CellTypeScript = 64,
    TxLockScript = 96,
    TxTypeScript = 128,
    BlockHash = 160,
    BlockNumber = 192,
    CheckPointIndex = 208,
    Meta = 224,
}

impl Key<'_> {
    pub fn into_vec(self) -> Vec<u8> {
        self.into()
    }
}

impl<'a> From<Key<'a>> for Vec<u8> {
    fn from(key: Key<'a>) -> Vec<u8> {
        let mut encoded = Vec::new();

        match key {
            Key::TxHash(tx_hash) => {
                encoded.push(KeyPrefix::TxHash as u8);
                encoded.extend_from_slice(tx_hash.as_slice());
            }
            Key::CellLockScript(script, block_number, tx_index, output_index) => {
                encoded.push(KeyPrefix::CellLockScript as u8);
                append_key(&mut encoded, script, block_number, tx_index, output_index);
            }
            Key::CellTypeScript(script, block_number, tx_index, output_index) => {
                encoded.push(KeyPrefix::CellTypeScript as u8);
                append_key(&mut encoded, script, block_number, tx_index, output_index);
            }
            Key::TxLockScript(script, block_number, tx_index, io_index, io_type) => {
                encoded.push(KeyPrefix::TxLockScript as u8);
                append_key(&mut encoded, script, block_number, tx_index, io_index);
                match io_type {
                    CellType::Input => encoded.push(0),
                    CellType::Output => encoded.push(1),
                }
            }
            Key::TxTypeScript(script, block_number, tx_index, io_index, io_type) => {
                encoded.push(KeyPrefix::TxTypeScript as u8);
                append_key(&mut encoded, script, block_number, tx_index, io_index);
                match io_type {
                    CellType::Input => encoded.push(0),
                    CellType::Output => encoded.push(1),
                }
            }
            Key::BlockHash(block_hash) => {
                encoded.push(KeyPrefix::BlockHash as u8);
                encoded.extend_from_slice(block_hash.as_slice());
            }
            Key::BlockNumber(block_number) => {
                encoded.push(KeyPrefix::BlockNumber as u8);
                encoded.extend_from_slice(&block_number.to_be_bytes());
            }
            Key::CheckPointIndex(index) => {
                encoded.push(KeyPrefix::CheckPointIndex as u8);
                encoded.extend_from_slice(&index.to_be_bytes());
            }
            Key::Meta(meta_key) => {
                encoded.push(KeyPrefix::Meta as u8);
                encoded.extend_from_slice(meta_key.as_bytes());
            }
        }
        encoded
    }
}

impl<'a> From<Value<'a>> for Vec<u8> {
    fn from(value: Value<'a>) -> Vec<u8> {
        match value {
            Value::Transaction(block_number, tx_index, transaction) => {
                let mut encoded = Vec::new();
                encoded.extend_from_slice(&block_number.to_be_bytes());
                encoded.extend_from_slice(&tx_index.to_be_bytes());
                encoded.extend_from_slice(transaction.as_slice());
                encoded
            }
            Value::TxHash(tx_hash) => tx_hash.as_slice().into(),
            Value::HeaderWithExtension(hwe) => hwe.to_vec(),
            Value::BlockHash(block_hash) => block_hash.as_slice().into(),
            Value::BlockFilterHash(block_filter_hash) => block_filter_hash.as_slice().into(),
            Value::Meta(meta_value) => meta_value,
        }
    }
}

fn append_key(
    encoded: &mut Vec<u8>,
    script: &Script,
    block_number: u64,
    tx_index: u32,
    io_index: u32,
) {
    encoded.extend_from_slice(&extract_raw_data(script));
    encoded.extend_from_slice(&block_number.to_be_bytes());
    encoded.extend_from_slice(&tx_index.to_be_bytes());
    encoded.extend_from_slice(&io_index.to_be_bytes());
}

/// Extract concatenated raw bytes `[code_hash:32][hash_type:1][args...]` from a script.
pub fn extract_raw_data(script: &Script) -> Vec<u8> {
    [
        script.code_hash().as_slice(),
        script.hash_type().as_slice(),
        &script.args().raw_data(),
    ]
    .concat()
}

/// Decode `(block_number, tx_index, output_index)` from a `CellLockScript`/`CellTypeScript` key.
pub(crate) fn decode_cell_key_suffix(key: &[u8]) -> Option<(u64, u32, u32)> {
    if key.len() < CELL_KEY_SUFFIX_LEN {
        return None;
    }
    let suffix = &key[key.len() - CELL_KEY_SUFFIX_LEN..];
    let block_number = u64::from_be_bytes(suffix[0..8].try_into().ok()?);
    let tx_index = u32::from_be_bytes(suffix[8..12].try_into().ok()?);
    let output_index = u32::from_be_bytes(suffix[12..16].try_into().ok()?);
    Some((block_number, tx_index, output_index))
}

/// Decode `(block_number, tx_index, io_index, io_type)` from a `TxLockScript`/`TxTypeScript` key.
pub(crate) fn decode_tx_key_suffix(key: &[u8]) -> Option<(u64, u32, u32, CellType)> {
    if key.len() < TX_KEY_SUFFIX_LEN {
        return None;
    }
    let suffix = &key[key.len() - TX_KEY_SUFFIX_LEN..];
    let block_number = u64::from_be_bytes(suffix[0..8].try_into().ok()?);
    let tx_index = u32::from_be_bytes(suffix[8..12].try_into().ok()?);
    let io_index = u32::from_be_bytes(suffix[12..16].try_into().ok()?);
    let io_type = if suffix[16] == 0 {
        CellType::Input
    } else {
        CellType::Output
    };
    Some((block_number, tx_index, io_index, io_type))
}
