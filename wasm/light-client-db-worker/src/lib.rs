use std::cell::RefCell;
use std::str::FromStr;

use idb::{Database, TransactionMode, TransactionResult};
use light_client_db_common::{
    read_command_payload, write_command_with_payload, DbCommandRequest, DbCommandResponse,
    InputCommand, OutputCommand,
};
use log::{debug, info};
use wasm_bindgen::{prelude::wasm_bindgen, JsCast, JsValue};
use web_sys::js_sys::{Int32Array, SharedArrayBuffer, Uint8Array};

use db::{handle_db_command, open_database};
use util::{wait_for_command, wait_for_command_sync};

mod db;
mod util;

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
        *v.borrow_mut() = Some(
            input
                .dyn_into()
                .expect("input buffer must be a SharedArrayBuffer"),
        );
    });
    OUTPUT_BUFFER.with(|v| {
        *v.borrow_mut() = Some(
            output
                .dyn_into()
                .expect("output buffer must be a SharedArrayBuffer"),
        );
    });
}

const STORE_NAME: &str = "main-store";

#[wasm_bindgen]
/// Enter the main loop of db worker. Once entered, db worker will read commands from input buffer (previously set by set_shared_array), handle it, and write response to output buffer.
/// log_level - Level of logs, such as `debug`, `info`.
pub async fn main_loop(log_level: &str) {
    wasm_logger::init(wasm_logger::Config::new(
        log::Level::from_str(log_level).expect("Invalid log level"),
    ));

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

    let mut db: Option<Database> = None;

    loop {
        let cmd = wait_for_command(&input_i32_arr, InputCommand::Waiting)
            .await
            .expect("Unable to wait for command");
        // Clean it to avoid infinite loop
        input_i32_arr.set_index(0, InputCommand::Waiting as i32);
        log::trace!("Received input command: {:?}", cmd);
        match cmd {
            InputCommand::OpenDatabase => {
                let database_name =
                    read_command_payload::<String>(&input_i32_arr, &input_u8_arr).unwrap();
                match open_database(&database_name).await {
                    Ok(o) => {
                        db = Some(o);
                        write_command_with_payload(
                            OutputCommand::OpenDatabaseResponse as i32,
                            light_client_db_common::READ_SNAPSHOT_WORKER_VERSION,
                            &output_i32_arr,
                            &output_u8_arr,
                        )
                        .unwrap();
                    }
                    Err(err) => write_command_with_payload(
                        OutputCommand::Error as i32,
                        format!("{:?}", err),
                        &output_i32_arr,
                        &output_u8_arr,
                    )
                    .unwrap(),
                }
            }
            InputCommand::DbRequest => {
                let db_cmd = read_command_payload(&input_i32_arr, &input_u8_arr).unwrap();
                let db = db.as_ref().expect("Database not opened yet");
                let result = handle_db_command(db, STORE_NAME, db_cmd, None).await;
                debug!("db command result: {:?}", result);
                match result {
                    Ok(o) => write_command_with_payload(
                        OutputCommand::DbResponse as i32,
                        &o,
                        &output_i32_arr,
                        &output_u8_arr,
                    )
                    .unwrap(),
                    Err(e) => write_command_with_payload(
                        OutputCommand::Error as i32,
                        format!("{:?}", e),
                        &output_i32_arr,
                        &output_u8_arr,
                    )
                    .unwrap(),
                };
            }
            InputCommand::BeginReadSnapshot => {
                let db = db.as_ref().expect("Database not opened yet");
                let tran = match db.transaction(&[STORE_NAME], TransactionMode::ReadOnly) {
                    Ok(tran) => tran,
                    Err(err) => {
                        write_command_with_payload(
                            OutputCommand::Error as i32,
                            format!("Failed to create read snapshot transaction: {err:?}"),
                            &output_i32_arr,
                            &output_u8_arr,
                        )
                        .unwrap();
                        continue;
                    }
                };
                let store = match tran.object_store(STORE_NAME) {
                    Ok(store) => store,
                    Err(err) => {
                        if let Ok(tran) = tran.abort() {
                            let _ = tran.await;
                        }
                        write_command_with_payload(
                            OutputCommand::Error as i32,
                            format!("Unable to find store {STORE_NAME}: {err:?}"),
                            &output_i32_arr,
                            &output_u8_arr,
                        )
                        .unwrap();
                        continue;
                    }
                };
                write_command_with_payload(
                    OutputCommand::DbResponse as i32,
                    DbCommandResponse::SnapshotReady,
                    &output_i32_arr,
                    &output_u8_arr,
                )
                .unwrap();

                let mut shutdown_requested = false;
                loop {
                    let snapshot_cmd =
                        wait_for_command_sync(&input_i32_arr, InputCommand::Waiting).unwrap();
                    input_i32_arr.set_index(0, InputCommand::Waiting as i32);
                    match snapshot_cmd {
                        InputCommand::DbRequest => {
                            let db_cmd: DbCommandRequest =
                                read_command_payload(&input_i32_arr, &input_u8_arr).unwrap();
                            let response = match db_cmd {
                                DbCommandRequest::Read { .. }
                                | DbCommandRequest::ScanPage { .. } => {
                                    handle_db_command(db, STORE_NAME, db_cmd, Some(store.clone()))
                                        .await
                                }
                                _ => Err(anyhow::anyhow!(
                                    "Read snapshot only supports Read and ScanPage commands"
                                )),
                            };
                            match response {
                                Ok(resp) => write_command_with_payload(
                                    OutputCommand::DbResponse as i32,
                                    &resp,
                                    &output_i32_arr,
                                    &output_u8_arr,
                                )
                                .unwrap(),
                                Err(err) => write_command_with_payload(
                                    OutputCommand::Error as i32,
                                    format!("{err:?}"),
                                    &output_i32_arr,
                                    &output_u8_arr,
                                )
                                .unwrap(),
                            }
                        }
                        InputCommand::EndReadSnapshot => break,
                        InputCommand::Shutdown => {
                            shutdown_requested = true;
                            break;
                        }
                        InputCommand::Waiting
                        | InputCommand::OpenDatabase
                        | InputCommand::BeginReadSnapshot => {
                            log::warn!(
                                "Unexpected command during read snapshot: {:?}",
                                snapshot_cmd
                            );
                            write_command_with_payload(
                                OutputCommand::Error as i32,
                                format!(
                                    "Unexpected command during read snapshot: {:?}",
                                    snapshot_cmd
                                ),
                                &output_i32_arr,
                                &output_u8_arr,
                            )
                            .unwrap();
                            continue;
                        }
                    }
                }
                if shutdown_requested {
                    break;
                }
                match tran.await {
                    Ok(TransactionResult::Committed) => write_command_with_payload(
                        OutputCommand::DbResponse as i32,
                        DbCommandResponse::SnapshotClosed,
                        &output_i32_arr,
                        &output_u8_arr,
                    )
                    .unwrap(),
                    Ok(TransactionResult::Aborted) => write_command_with_payload(
                        OutputCommand::Error as i32,
                        "Read snapshot transaction aborted".to_string(),
                        &output_i32_arr,
                        &output_u8_arr,
                    )
                    .unwrap(),
                    Err(err) => write_command_with_payload(
                        OutputCommand::Error as i32,
                        format!("Read snapshot transaction failed: {err:?}"),
                        &output_i32_arr,
                        &output_u8_arr,
                    )
                    .unwrap(),
                }
            }
            InputCommand::Shutdown => break,
            InputCommand::Waiting => continue,
            InputCommand::EndReadSnapshot => unreachable!(),
        }
    }
    info!("Db worker main loop exited");
}
