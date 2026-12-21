//! Service layer abstractions and implementations shared across native RPC and Wasm.

mod chain;
mod helpers;
mod query;
mod types;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;

pub use chain::{LightClientChainService, LightClientNetworkService};
pub use query::LightClientService;
pub use types::*;
