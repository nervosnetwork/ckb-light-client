// Service layer modules
//
// This module contains the service layer abstractions and implementations
// for the CKB Light Client, eliminating code duplication between RPC and WASM.

mod helpers;
/// Unified Service Layer Implementation
///
/// This module contains the business logic for get_cells, get_transactions, get_cells_capacity,
/// and other methods that were previously duplicated between RPC and WASM implementations.
///
/// The Service struct is generic over storage backends via the LightClientStorage trait,
/// allowing it to work with RocksDB, SQLite, or IndexedDB without code duplication.
mod impls;
mod types;

// Re-export types
pub use types::*;

// Re-export service implementations
pub use impls::{LightClientChainService, LightClientNetworkService, LightClientService};

// Helper functions are only used internally by impls module
// No need to re-export them
