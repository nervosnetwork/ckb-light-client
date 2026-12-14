use anyhow::anyhow;
use anyhow::Context;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use web_sys::js_sys::{Atomics, Int32Array, Uint8Array};

#[cfg(test)]
pub mod tests;

#[derive(Serialize, Deserialize, Debug)]
/// Represent a key-value pair
pub struct KVPair {
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

/// One mutation in an ordered, atomic write batch.
#[derive(Serialize, Deserialize, Debug)]
pub enum BatchOperation {
    Put(KVPair),
    Delete(Vec<u8>),
}

/// Direction for iteration (forward or backward)
#[derive(Serialize, Deserialize, Default, Debug, Clone, Copy, PartialEq, Eq)]
pub enum IteratorDirection {
    #[default]
    Forward,
    Reverse,
}

/// Specifies where to start iteration
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum IteratorStart {
    /// Start from the specified key (inclusive)
    From(Vec<u8>),
    /// Start strictly beyond the key in the selected direction, even if absent
    After(Vec<u8>),
}

impl IteratorStart {
    /// Get the key bytes
    pub fn key(&self) -> &[u8] {
        match self {
            IteratorStart::From(key) => key,
            IteratorStart::After(key) => key,
        }
    }

    /// Returns true if the first matching entry should be skipped
    pub fn should_skip_first(&self) -> bool {
        matches!(self, IteratorStart::After(_))
    }
}

#[derive(Serialize, Deserialize, Debug)]
/// Response of [`DbCommandRequest`].
pub enum DbCommandResponse {
    Read {
        values: Vec<Option<Vec<u8>>>,
    },
    Put,
    Delete,
    Batch,
    /// Bounded page returned by [`DbCommandRequest::ScanPage`].
    ScanPage {
        kvs: Vec<KVPair>,
        has_more: bool,
    },
    /// Confirms that [`InputCommand::BeginReadSnapshot`] opened a read-only transaction.
    SnapshotReady,
    /// Confirms that [`InputCommand::EndReadSnapshot`] closed the read-only transaction.
    SnapshotClosed,
}

#[derive(Deserialize, Serialize, Debug)]
/// Represent a database command
pub enum DbCommandRequest {
    /// Read the value corresponding to a series of keys.
    Read { keys: Vec<Vec<u8>> },
    /// Write a series of key-value pairs into database.
    Put { kvs: Vec<KVPair> },
    /// Remove a series of entries from database.
    Delete { keys: Vec<Vec<u8>> },
    /// Apply mutations in order in a single read-write transaction.
    Batch { operations: Vec<BatchOperation> },
    /// Read one bounded page of key-value pairs within a read-only transaction.
    ScanPage {
        start: IteratorStart,
        direction: IteratorDirection,
        prefix: Option<Vec<u8>>,
        limit: usize,
        max_bytes: usize,
    },
}

#[repr(i32)]
#[derive(Debug)]
/// Represent a 4-byte command which will be put in input buffer
pub enum InputCommand {
    /// Indicates that there is no command and light client is waiting for next call
    Waiting = 0,
    /// Open database, payload: database name (string), bincode encoded
    OpenDatabase = 1,
    /// Execute a database command, payload: DbCommandRequest, bincode encoded
    DbRequest = 2,
    /// Shutdown db worker, exiting main loop
    Shutdown = 3,
    /// Open a read-only snapshot transaction held open across subsequent read
    /// requests until [`crate::InputCommand::EndReadSnapshot`].
    BeginReadSnapshot = 4,
    /// Close the active read-only snapshot transaction.
    EndReadSnapshot = 5,
}

impl TryFrom<i32> for InputCommand {
    type Error = anyhow::Error;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Waiting),
            1 => Ok(Self::OpenDatabase),
            2 => Ok(Self::DbRequest),
            3 => Ok(Self::Shutdown),
            4 => Ok(Self::BeginReadSnapshot),
            5 => Ok(Self::EndReadSnapshot),
            s => Err(anyhow!("Invalid command: {}", s)),
        }
    }
}

#[repr(i32)]
#[derive(Debug)]
/// Represent a 4-byte command which will be put in output buffer
pub enum OutputCommand {
    /// Waiting for db worker to handle the command
    Waiting = 0,
    /// Successful response of OpenDatabase
    OpenDatabaseResponse = 1,
    /// Successful response of DbRequest, payload: bincode-encoded DbCommandResponse
    DbResponse = 2,
    /// Error of OpenDatabaseRequest or DbRequest, payload: bincode-encoded string
    Error = 10,
}

impl TryFrom<i32> for OutputCommand {
    type Error = anyhow::Error;

    fn try_from(value: i32) -> Result<Self, <OutputCommand as TryFrom<i32>>::Error> {
        match value {
            0 => Ok(Self::Waiting),
            1 => Ok(Self::OpenDatabaseResponse),
            2 => Ok(Self::DbResponse),
            10 => Ok(Self::Error),
            s => Err(anyhow!("Invalid command: {}", s)),
        }
    }
}

/// Convert IteratorDirection to idb::CursorDirection
pub fn iterator_direction_to_idb(dir: IteratorDirection) -> idb::CursorDirection {
    match dir {
        IteratorDirection::Forward => idb::CursorDirection::NextUnique,
        IteratorDirection::Reverse => idb::CursorDirection::PrevUnique,
    }
}

/// Fill an input/output buffer with a command tag and bincode payload
/// (`[4-byte command][4-byte payload length][payload]`).
pub fn write_command_with_payload<T: Serialize>(
    cmd: i32,
    data: T,
    i32arr: &Int32Array,
    u8arr: &Uint8Array,
) -> anyhow::Result<()> {
    let result_buf = bincode::serialize(&data)
        .with_context(|| anyhow!("Failed to serialize command payload"))?;

    i32arr.set_index(1, result_buf.len() as i32);
    u8arr
        .subarray(8, 8 + result_buf.len() as u32)
        .copy_from(&result_buf);
    i32arr.set_index(0, cmd);
    Atomics::notify(i32arr, 0).map_err(|e| anyhow!("Failed to notify: {e:?}"))?;
    Ok(())
}

/// Fill an input/output buffer with a command tag and JSON payload.
pub fn write_command_with_payload_json<T: Serialize>(
    cmd: i32,
    data: T,
    i32arr: &Int32Array,
    u8arr: &Uint8Array,
) -> anyhow::Result<()> {
    let result_buf = serde_json::to_vec(&data)
        .with_context(|| anyhow!("Failed to serialize command payload"))?;

    i32arr.set_index(1, result_buf.len() as i32);
    u8arr
        .subarray(8, 8 + result_buf.len() as u32)
        .copy_from(&result_buf);
    i32arr.set_index(0, cmd);
    Atomics::notify(i32arr, 0).map_err(|e| anyhow!("Failed to notify: {e:?}"))?;
    Ok(())
}

/// Read the bincode payload from an input/output buffer.
pub fn read_command_payload<T: DeserializeOwned>(
    i32arr: &Int32Array,
    u8arr: &Uint8Array,
) -> anyhow::Result<T> {
    let length = i32arr.get_index(1) as u32;
    let mut buf = vec![0u8; length as usize];
    u8arr.subarray(8, 8 + length).copy_to(&mut buf);

    let result =
        bincode::deserialize::<T>(&buf).with_context(|| anyhow!("Failed to decode command"))?;
    Ok(result)
}

/// OpenDatabaseResponse capability version advertising `BeginReadSnapshot`,
/// `EndReadSnapshot`, and `DbCommandRequest::ScanPage`.
pub const READ_SNAPSHOT_WORKER_VERSION: u8 = 3;

/// Verify that the database worker advertises support for read snapshots.
pub fn require_read_snapshot_worker(version: u8) -> anyhow::Result<()> {
    if version < READ_SNAPSHOT_WORKER_VERSION {
        anyhow::bail!(
            "database worker does not support read snapshots; rebuild client and worker together"
        );
    }
    Ok(())
}
