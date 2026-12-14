//! Shared query parameter validation and filter parsing for RPC and Wasm service endpoints.

use ckb_types::{core, packed};

use crate::error::{Error, Result};
use crate::service::SearchKey;
use crate::storage::extract_raw_data;

const MAX_PREFIX_SEARCH_SIZE: usize = u16::MAX as usize;

/// Parsed filter options:
/// `(filter_prefix, script_len_range, output_data_len_range, output_capacity_range, block_range)`.
pub(crate) type FilterOptions = (
    Option<Vec<u8>>,
    Option<[usize; 2]>,
    Option<[usize; 2]>,
    Option<[core::Capacity; 2]>,
    Option<[core::BlockNumber; 2]>,
);

/// Validate that `search_key.script.args` fits within the prefix search limit.
pub(crate) fn validate_search_script_len(search_key: &SearchKey) -> Result<()> {
    let script: packed::Script = search_key.script.clone().into();
    if script.args().len() > MAX_PREFIX_SEARCH_SIZE {
        return Err(Error::config(format!(
            "search_key.script.args len should be less than {MAX_PREFIX_SEARCH_SIZE}"
        )));
    }
    Ok(())
}

/// Build filter options from search parameters.
pub(crate) fn build_filter_options(search_key: SearchKey) -> Result<FilterOptions> {
    let filter = search_key.filter.unwrap_or_default();

    let filter_script_prefix = if let Some(script) = filter.script {
        let script: packed::Script = script.into();
        if script.args().len() > MAX_PREFIX_SEARCH_SIZE {
            return Err(Error::config(format!(
                "search_key.filter.script.args len should be less than {MAX_PREFIX_SEARCH_SIZE}"
            )));
        }
        Some(extract_raw_data(&script))
    } else {
        None
    };

    let filter_script_len_range = filter.script_len_range.map(|[r0, r1]| {
        [
            Into::<u64>::into(r0) as usize,
            Into::<u64>::into(r1) as usize,
        ]
    });

    let filter_output_data_len_range = filter.output_data_len_range.map(|[r0, r1]| {
        [
            Into::<u64>::into(r0) as usize,
            Into::<u64>::into(r1) as usize,
        ]
    });

    let filter_output_capacity_range = filter.output_capacity_range.map(|[r0, r1]| {
        [
            core::Capacity::shannons(r0.into()),
            core::Capacity::shannons(r1.into()),
        ]
    });

    let filter_block_range = filter.block_range.map(|r| [r[0].into(), r[1].into()]);

    Ok((
        filter_script_prefix,
        filter_script_len_range,
        filter_output_data_len_range,
        filter_output_capacity_range,
        filter_block_range,
    ))
}
