use std::{
    cell::RefCell,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
};

use anyhow::{anyhow, bail, Context};
use ckb_types::{
    core::{
        cell::{CellMeta, CellStatus},
        HeaderView, TransactionInfo,
    },
    packed::{CellOutput, OutPoint},
    prelude::*,
};
use light_client_db_common::{
    read_command_payload, write_command_with_payload, BatchOperation, DbCommandRequest,
    DbCommandResponse, InputCommand, OutputCommand,
};
use log::debug;
use wasm_bindgen::{prelude::wasm_bindgen, JsCast, JsValue};
use web_sys::js_sys::{Atomics, Int32Array, SharedArrayBuffer, Uint8Array};

use super::super::backend::{BatchWriter, ReadSnapshot, ScanControl, ScanVisitor, StorageBackend};
use super::super::storage_trait::LightClientStorage;
use super::super::Byte32;
use super::iterator::{IteratorDirection, IteratorStart, KVPair};
use crate::error::{Error, Result};

thread_local! {
    static INPUT_BUFFER: RefCell<Option<SharedArrayBuffer>> = const { RefCell::new(None) };
    static OUTPUT_BUFFER: RefCell<Option<SharedArrayBuffer>> = const { RefCell::new(None) };
}
#[wasm_bindgen]
/// Set `SharedArrayBuffer` used for communicating with light client worker. This must be called before executing `main_loop`
/// input - The buffer used for sending data from light client worker to db worker
/// output - The buffer used for sending data from db worker to light client worker
pub fn set_shared_array(input: JsValue, output: JsValue) {
    console_error_panic_hook::set_once();
    INPUT_BUFFER.with(|v| {
        *v.borrow_mut() = Some(input.dyn_into().unwrap());
    });
    OUTPUT_BUFFER.with(|v| {
        *v.borrow_mut() = Some(output.dyn_into().unwrap());
    });
}

#[derive(Clone)]
/// The channel used for communicating with db worker
struct CommunicationChannel {
    input_i32_arr: Int32Array,
    input_u8_arr: Uint8Array,
    output_i32_arr: Int32Array,
    output_u8_arr: Uint8Array,
}

impl CommunicationChannel {
    /// Create a [`crate::storage::db::browser::CommunicationChannel`] from global stored buffers
    fn prepare_from_global() -> Self {
        let (input_i32_arr, input_u8_arr) = INPUT_BUFFER.with(|x| {
            let binding = x.borrow();
            let buf = binding.as_ref().unwrap();
            (Int32Array::new(buf), Uint8Array::new(buf))
        });
        let (output_i32_arr, output_u8_arr) = OUTPUT_BUFFER.with(|x| {
            let binding = x.borrow();
            let buf = binding.as_ref().unwrap();
            (Int32Array::new(buf), Uint8Array::new(buf))
        });
        Self {
            input_i32_arr,
            input_u8_arr,
            output_i32_arr,
            output_u8_arr,
        }
    }
    /// Open the database
    fn open_database(&self, store_name: &str) {
        let CommunicationChannel {
            input_i32_arr,
            input_u8_arr,
            output_i32_arr,
            output_u8_arr,
        } = &self;
        output_i32_arr.set_index(0, InputCommand::Waiting as i32);
        write_command_with_payload(
            InputCommand::OpenDatabase as i32,
            store_name,
            input_i32_arr,
            input_u8_arr,
        )
        .with_context(|| anyhow!("Failed to write db command"))
        .unwrap();
        Atomics::wait(output_i32_arr, 0, OutputCommand::Waiting as i32).unwrap();
        let output_cmd = OutputCommand::try_from(output_i32_arr.get_index(0)).unwrap();
        match output_cmd {
            OutputCommand::OpenDatabaseResponse => {
                let version =
                    read_command_payload::<u8>(output_i32_arr, output_u8_arr).unwrap_or(0);
                READ_SNAPSHOT_SUPPORTED.store(
                    light_client_db_common::require_read_snapshot_worker(version).is_ok(),
                    Ordering::SeqCst,
                );
                DB_INITIALIZED.store(true, Ordering::SeqCst);
            }
            OutputCommand::Error => panic!(
                "{}",
                read_command_payload::<String>(output_i32_arr, output_u8_arr).unwrap()
            ),
            OutputCommand::Waiting | OutputCommand::DbResponse => {
                unreachable!()
            }
        }
    }

    /// Execute a database command and retrieve the response (or error).
    fn dispatch_database_command(
        &self,
        cmd: DbCommandRequest,
    ) -> anyhow::Result<DbCommandResponse> {
        if SNAPSHOT_ACTIVE.load(Ordering::SeqCst) {
            bail!("cannot dispatch non-snapshot database command while a read snapshot is active");
        }
        debug!("Dispatching database command: {:?}", cmd);
        let CommunicationChannel {
            input_i32_arr,
            input_u8_arr,
            output_i32_arr,
            ..
        } = self;
        output_i32_arr.set_index(0, OutputCommand::Waiting as i32);
        write_command_with_payload(
            InputCommand::DbRequest as i32,
            cmd,
            input_i32_arr,
            input_u8_arr,
        )
        .with_context(|| anyhow!("Failed to write db command"))?;
        self.wait_simple_response()
    }
    fn wait_simple_response(&self) -> anyhow::Result<DbCommandResponse> {
        let CommunicationChannel {
            output_i32_arr,
            output_u8_arr,
            ..
        } = self;
        Atomics::wait(output_i32_arr, 0, OutputCommand::Waiting as i32).unwrap();
        let output_cmd = OutputCommand::try_from(output_i32_arr.get_index(0)).unwrap();
        output_i32_arr.set_index(0, OutputCommand::Waiting as i32);
        match output_cmd {
            OutputCommand::DbResponse => {
                read_command_payload::<DbCommandResponse>(output_i32_arr, output_u8_arr)
            }
            OutputCommand::Error => {
                let payload = read_command_payload::<String>(output_i32_arr, output_u8_arr)?;
                bail!("{}", payload);
            }
            other => bail!("Unexpected db worker response: {:?}", other),
        }
    }

    fn begin_read_snapshot(&self) -> anyhow::Result<()> {
        let CommunicationChannel {
            input_i32_arr,
            input_u8_arr,
            output_i32_arr,
            ..
        } = self;
        output_i32_arr.set_index(0, OutputCommand::Waiting as i32);
        write_command_with_payload(
            InputCommand::BeginReadSnapshot as i32,
            (),
            input_i32_arr,
            input_u8_arr,
        )
        .with_context(|| anyhow!("Failed to write BeginReadSnapshot command"))?;
        match self.wait_simple_response()? {
            DbCommandResponse::SnapshotReady => Ok(()),
            other => bail!("Unexpected BeginReadSnapshot response: {:?}", other),
        }
    }

    fn end_read_snapshot(&self) -> anyhow::Result<()> {
        let CommunicationChannel {
            input_i32_arr,
            input_u8_arr,
            output_i32_arr,
            ..
        } = self;
        output_i32_arr.set_index(0, OutputCommand::Waiting as i32);
        write_command_with_payload(
            InputCommand::EndReadSnapshot as i32,
            (),
            input_i32_arr,
            input_u8_arr,
        )
        .with_context(|| anyhow!("Failed to write EndReadSnapshot command"))?;
        match self.wait_simple_response()? {
            DbCommandResponse::SnapshotClosed => Ok(()),
            other => bail!("Unexpected EndReadSnapshot response: {:?}", other),
        }
    }

    fn dispatch_snapshot_command(
        &self,
        cmd: DbCommandRequest,
    ) -> anyhow::Result<DbCommandResponse> {
        let CommunicationChannel {
            input_i32_arr,
            input_u8_arr,
            output_i32_arr,
            ..
        } = self;
        output_i32_arr.set_index(0, OutputCommand::Waiting as i32);
        write_command_with_payload(
            InputCommand::DbRequest as i32,
            cmd,
            input_i32_arr,
            input_u8_arr,
        )
        .with_context(|| anyhow!("Failed to write snapshot db command"))?;
        self.wait_simple_response()
    }
}

static DB_INITIALIZED: AtomicBool = AtomicBool::new(false);
static READ_SNAPSHOT_SUPPORTED: AtomicBool = AtomicBool::new(false);
static SNAPSHOT_ACTIVE: AtomicBool = AtomicBool::new(false);

const BROWSER_SCAN_PAGE_LIMIT: usize = 64;
const BROWSER_SCAN_PAGE_MAX_BYTES: usize = 256 * 1024;

struct BrowserReadSnapshot<'a> {
    channel: &'a CommunicationChannel,
}

impl Drop for BrowserReadSnapshot<'_> {
    fn drop(&mut self) {
        let _ = self.channel.end_read_snapshot();
        SNAPSHOT_ACTIVE.store(false, Ordering::SeqCst);
    }
}

impl ReadSnapshot for BrowserReadSnapshot<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let response = self
            .channel
            .dispatch_snapshot_command(DbCommandRequest::Read {
                keys: vec![key.to_vec()],
            })
            .map_err(|error| Error::Indexdb(format!("{error:?}")))?;
        match response {
            DbCommandResponse::Read { mut values } if values.len() == 1 => {
                Ok(values.pop().unwrap())
            }
            _ => Err(Error::Indexdb("invalid snapshot read response".into())),
        }
    }

    fn get_many(&self, keys: &[Vec<u8>]) -> Result<Vec<Option<Vec<u8>>>> {
        let response = self
            .channel
            .dispatch_snapshot_command(DbCommandRequest::Read {
                keys: keys.to_vec(),
            })
            .map_err(|error| Error::Indexdb(format!("{error:?}")))?;
        match response {
            DbCommandResponse::Read { values } if values.len() == keys.len() => Ok(values),
            _ => Err(Error::Indexdb(
                "invalid snapshot multi-key read response".into(),
            )),
        }
    }

    fn scan(
        &self,
        start: &IteratorStart,
        direction: IteratorDirection,
        prefix: Option<&[u8]>,
        visitor: &mut ScanVisitor<'_>,
    ) -> Result<()> {
        let mut current_start = start.clone();
        let prefix_vec = prefix.map(|p| p.to_vec());
        loop {
            let response = self
                .channel
                .dispatch_snapshot_command(DbCommandRequest::ScanPage {
                    start: current_start,
                    direction,
                    prefix: prefix_vec.clone(),
                    limit: BROWSER_SCAN_PAGE_LIMIT,
                    max_bytes: BROWSER_SCAN_PAGE_MAX_BYTES,
                })
                .map_err(|error| Error::Indexdb(format!("{error:?}")))?;
            let (kvs, has_more) = match response {
                DbCommandResponse::ScanPage { kvs, has_more } => (kvs, has_more),
                _ => return Err(Error::Indexdb("invalid snapshot scan page response".into())),
            };
            if kvs.is_empty() {
                break;
            }
            let last_key = kvs.last().unwrap().key.clone();
            for kv in kvs {
                if matches!(visitor(&kv.key, &kv.value)?, ScanControl::Break) {
                    return Ok(());
                }
            }
            if !has_more {
                break;
            }
            current_start = IteratorStart::After(last_key);
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct Storage {
    channel: CommunicationChannel,
    write_lock: Arc<Mutex<()>>,
}
/// We are sure that a single light-client-wasm instance will only run on one thread.
/// So it's safe to implement [`std::marker::Send`] + [`std::marker::Sync`] for [`crate::storage::db::browser::Storage`]
unsafe impl Sync for Storage {}
unsafe impl Send for Storage {}

impl Storage {
    pub fn shutdown(&self) {
        let CommunicationChannel {
            input_i32_arr,
            input_u8_arr,
            output_i32_arr,
            ..
        } = &self.channel;
        output_i32_arr.set_index(0, InputCommand::Waiting as i32);
        write_command_with_payload(
            InputCommand::Shutdown as i32,
            (),
            input_i32_arr,
            input_u8_arr,
        )
        .unwrap();
    }
    pub fn new<P: AsRef<Path>>(path: P) -> Self {
        let chan = CommunicationChannel::prepare_from_global();
        if !DB_INITIALIZED.load(std::sync::atomic::Ordering::SeqCst) {
            chan.open_database(path.as_ref().to_str().unwrap());
            DB_INITIALIZED.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        Self {
            channel: chan,
            write_lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn get<K: AsRef<[u8]>>(&self, key: K) -> Result<Option<Vec<u8>>> {
        let values = self
            .channel
            .dispatch_database_command(DbCommandRequest::Read {
                keys: vec![key.as_ref().to_vec()],
            })
            .map_err(|e| Error::Indexdb(format!("{:?}", e)))?;
        match values {
            DbCommandResponse::Read { values } => Ok(values.into_iter().last().unwrap()),
            _ => unreachable!(),
        }
    }

    pub fn cell(&self, out_point: &OutPoint, _eager_load: bool) -> CellStatus {
        if let Ok(Some(stored)) = crate::storage::engine::StorageEngine::attached(self)
            .canonical_transaction(&out_point.tx_hash())
        {
            let block_number = stored.number;
            let tx_index = stored.index;
            let tx = stored.transaction;
            let header = stored.header.into_view();
            let block_hash = header.hash();
            let output_index = out_point.index().unpack();
            let tx_index = crate::storage::engine::resolver_index(&tx, tx_index);
            let tx = tx.into_view();
            if let Some(cell_output) = tx.outputs().get(output_index) {
                let output_data = tx
                    .outputs_data()
                    .get(output_index)
                    .expect("output_data's index should be same as output")
                    .raw_data();
                let output_data_data_hash = CellOutput::calc_data_hash(&output_data);
                let cell_meta = CellMeta {
                    out_point: out_point.clone(),
                    cell_output,
                    transaction_info: Some(TransactionInfo {
                        block_hash,
                        block_epoch: header.epoch(),
                        block_number,
                        index: tx_index as usize,
                    }),
                    data_bytes: output_data.len() as u64,
                    mem_cell_data: Some(output_data),
                    mem_cell_data_hash: Some(output_data_data_hash),
                };
                return CellStatus::Live(cell_meta);
            }
        }
        CellStatus::Unknown
    }

    pub fn get_header(&self, hash: &Byte32) -> Option<HeaderView> {
        LightClientStorage::get_header(self, hash)
    }
}

pub struct Batch {
    operations: Vec<BatchOperation>,
    comm_arrays: CommunicationChannel,
}

// Implement BatchWriter trait for Batch
impl BatchWriter for Batch {
    fn put(&mut self, key: &[u8], value: &[u8]) {
        self.operations.push(BatchOperation::Put(KVPair {
            key: key.to_vec(),
            value: value.to_vec(),
        }));
    }

    fn delete(&mut self, key: &[u8]) {
        self.operations.push(BatchOperation::Delete(key.to_vec()));
    }

    fn commit(self) -> Result<()> {
        if !self.operations.is_empty() {
            self.comm_arrays
                .dispatch_database_command(DbCommandRequest::Batch {
                    operations: self.operations,
                })
                .map(|_| ())
                .map_err(|e| Error::Indexdb(format!("{:?}", e)))?;
        }

        Ok(())
    }
}

// Implementation of StorageBackend trait for IndexedDB
impl StorageBackend for Storage {
    type Batch = Batch;

    fn open_read_snapshot(&self) -> Result<Box<dyn ReadSnapshot + '_>> {
        if !READ_SNAPSHOT_SUPPORTED.load(Ordering::SeqCst) {
            return Err(Error::Indexdb(
                "database worker does not support read snapshots".into(),
            ));
        }
        if SNAPSHOT_ACTIVE
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(Error::Indexdb(
                "nested read snapshot is not supported".into(),
            ));
        }
        if let Err(error) = self.channel.begin_read_snapshot() {
            SNAPSHOT_ACTIVE.store(false, Ordering::SeqCst);
            return Err(Error::Indexdb(format!("{error:?}")));
        }
        Ok(Box::new(BrowserReadSnapshot {
            channel: &self.channel,
        }))
    }

    fn engine_write_lock(&self) -> Option<&Mutex<()>> {
        Some(&self.write_lock)
    }

    fn get(&self, key: Vec<u8>) -> Result<Option<Vec<u8>>> {
        let values = self
            .channel
            .dispatch_database_command(DbCommandRequest::Read { keys: vec![key] })
            .map_err(|e| Error::Indexdb(format!("{:?}", e)))?;
        match values {
            DbCommandResponse::Read { values } => Ok(values.into_iter().last().unwrap()),
            _ => unreachable!(),
        }
    }

    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> Result<()> {
        self.channel
            .dispatch_database_command(DbCommandRequest::Put {
                kvs: vec![KVPair { key, value }],
            })
            .map(|_| ())
            .map_err(|e| Error::Indexdb(format!("{:?}", e)))
    }

    fn delete(&self, key: &[u8]) -> Result<()> {
        self.channel
            .dispatch_database_command(DbCommandRequest::Delete {
                keys: vec![key.to_vec()],
            })
            .map(|_| ())
            .map_err(|e| Error::Indexdb(format!("{:?}", e)))
    }

    fn batch(&self) -> Self::Batch {
        Batch {
            operations: vec![],
            comm_arrays: self.channel.clone(),
        }
    }
}

// Implementation of LightClientStorage trait for IndexedDB
// All methods use default implementations from the trait
impl LightClientStorage for Storage {}
