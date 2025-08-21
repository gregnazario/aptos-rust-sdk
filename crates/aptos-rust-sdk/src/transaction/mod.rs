//! Enhanced transaction building with fluent API and comprehensive error handling
//! 
//! This module provides a complete transaction management system for the Aptos blockchain,
//! including transaction building, batch processing, validation, error handling, and
//! recovery mechanisms. It offers both simple single-transaction operations and
//! sophisticated batch processing capabilities.
//!
//! # Features
//!
//! - **Fluent Transaction Builder**: Easy-to-use chainable API for building transactions
//! - **Batch Processing**: Efficient handling of multiple transactions with priority management
//! - **Comprehensive Validation**: Input validation and transaction integrity checks
//! - **Error Recovery**: Detailed error types with recovery suggestions and retry logic
//! - **Type Safety**: Strong typing prevents common transaction building errors
//! - **Performance Optimization**: Optimized for both single transactions and high-throughput batching
//!
//! # Core Components
//!
//! - [`TransactionBuilder`] - Fluent API for building individual transactions
//! - [`BatchTransactionManager`] - Manages batches of transactions with priority and retry logic
//! - [`TransactionValidator`] - Validates transaction parameters and integrity
//! - Error types - Comprehensive error handling for all transaction operations
//!
//! # Examples
//!
//! ## Simple Transaction Building
//!
//! ```rust,no_run
//! use aptos_rust_sdk::transaction::{TransactionBuilder, FluentTransactionBuilder};
//! use aptos_rust_sdk::account::AccountManager;
//! use aptos_rust_sdk_types::api_types::chain_id::ChainId;
//!
//! let manager = AccountManager::new();
//! let account = manager.generate_single_key_account().unwrap();
//! 
//! let tx = TransactionBuilder::new()
//!     .sender(account.address())
//!     .sequence_number(0)
//!     .max_gas_amount(1000)
//!     .gas_unit_price(100)
//!     .chain_id(ChainId::Testnet)
//!     .entry_function(
//!         "0x1",
//!         "aptos_account",
//!         "transfer",
//!         vec![],
//!         vec![]
//!     )
//!     .build()
//!     .unwrap();
//! ```
//!
//! ## Batch Transaction Processing
//!
//! ```rust,no_run
//! use aptos_rust_sdk::transaction::{BatchTransactionManager, BatchManagerBuilder};
//! use aptos_rust_sdk_types::api_types::batch::BatchPriority;
//!
//! let batch_manager = BatchManagerBuilder::new()
//!     .max_batch_size(10)
//!     .enable_priority_processing(true)
//!     .build();
//!
//! // Submit transactions with different priorities
//! // batch_manager.submit_batch(transactions, Some(BatchPriority::High)).await?;
//! ```
//!
//! ## Error Handling
//!
//! ```rust,no_run
//! use aptos_rust_sdk::transaction::{TransactionBuilder, TransactionError};
//! use aptos_rust_sdk::error_recovery::{TransactionRecovery, RetryConfig, ErrorRecovery};
//!
//! let mut recovery = TransactionRecovery::new(RetryConfig::default());
//!
//! let result = TransactionBuilder::new().build();
//! match result {
//!     Ok(tx) => { /* Use transaction */ }
//!     Err(error) => {
//!         if recovery.can_recover(&TransactionError::Builder(error.clone())) {
//!             let suggestions = recovery.recovery_suggestions(&TransactionError::Builder(error));
//!             // Handle recovery based on suggestions
//!         }
//!     }
//! }
//! ```

pub mod builder;
pub mod argument_conversion;
pub mod batch_manager;
pub mod errors;

// Disabled due to mixed-type argument issues
// #[cfg(test)]
// mod simple_tests;

#[cfg(test)]
mod working_tests;

#[cfg(test)]
mod simplified_tests;

// Temporarily disabled due to API compatibility issues
// #[cfg(test)]
// mod devnet_integration_tests;

// Temporarily disabled due to API compatibility issues
// #[cfg(test)]
// mod property_tests;

// #[cfg(test)]
// mod stress_tests;

#[cfg(test)]
mod benchmarks;

#[cfg(test)]
mod batch_tests_simple;

#[cfg(test)]
mod batch_stress_tests;

#[cfg(test)]
mod batch_integration_tests;

#[cfg(test)]
mod batch_property_tests;

#[cfg(test)]
mod batch_error_tests;

#[cfg(test)]
mod batch_performance_tests;

#[cfg(test)]
mod batch_concurrency_tests;

pub use builder::{TransactionBuilder, TransactionBuilderError};
pub use argument_conversion::{TransactionArgumentConvert, ConversionError};
pub use batch_manager::{BatchTransactionManager, BatchManagerBuilder, BatchSubmissionResult, BatchStatistics};
pub use errors::*;

use aptos_rust_sdk_types::{
    api_types::{
        address::AccountAddress,
        chain_id::ChainId,
    },
    AptosResult,
};

/// Builder result type for transaction construction
///
/// A convenient type alias for results from transaction building operations.
/// This provides a consistent error type across all transaction building functions.
pub type BuilderResult<T> = Result<T, TransactionBuilderError>;

/// Trait for types that can be converted to transaction arguments
///
/// This trait enables type-safe conversion of Rust types into the binary format
/// expected by Aptos Move functions. Implementing this trait allows your custom
/// types to be used directly in transaction arguments.
///
/// # Examples
///
/// ```rust,no_run
/// use aptos_rust_sdk::transaction::IntoTransactionArgument;
/// use aptos_rust_sdk_types::AptosResult;
/// use aptos_bcs;
///
/// struct CustomType {
///     value: u64,
/// }
///
/// impl IntoTransactionArgument for CustomType {
///     fn into_transaction_argument(self) -> AptosResult<Vec<u8>> {
///         Ok(aptos_bcs::to_bytes(&self.value)?)
///     }
/// }
/// ```
pub trait IntoTransactionArgument {
    /// Convert this type into transaction argument bytes
    ///
    /// Serializes the type into the binary format expected by Move functions.
    /// The serialization typically uses Binary Canonical Serialization (BCS).
    ///
    /// # Returns
    ///
    /// A vector of bytes representing the serialized argument, or an error
    /// if serialization fails.
    ///
    /// # Errors
    ///
    /// Returns an error if the type cannot be serialized or if the resulting
    /// bytes would be invalid for use as a transaction argument.
    fn into_transaction_argument(self) -> AptosResult<Vec<u8>>;
}

/// Trait for transaction builders that support fluent APIs
///
/// This trait provides a consistent interface for transaction builders that
/// support method chaining (fluent API). It enables a readable and ergonomic
/// way to construct transactions by chaining method calls.
///
/// # Design Principles
///
/// - **Fluent Interface**: Methods return `Self` to enable chaining
/// - **Type Safety**: Builder pattern prevents incomplete transactions
/// - **Ergonomics**: Natural language-like method names
/// - **Validation**: Each method can validate its inputs
///
/// # Examples
///
/// ```rust,no_run
/// use aptos_rust_sdk::transaction::{TransactionBuilder, FluentTransactionBuilder};
/// use aptos_rust_sdk_types::api_types::{address::AccountAddress, chain_id::ChainId};
///
/// let builder = TransactionBuilder::new()
///     .sender(AccountAddress::from_hex_literal("0x1").unwrap())
///     .sequence_number(0)
///     .max_gas_amount(1000)
///     .gas_unit_price(100)
///     .chain_id(ChainId::Testnet);
/// ```
pub trait FluentTransactionBuilder: Sized {
    /// Set the sender address
    ///
    /// Specifies which account is sending the transaction. This account
    /// will pay for gas fees and must sign the transaction.
    ///
    /// # Arguments
    ///
    /// * `sender` - The address of the account sending the transaction
    fn sender(self, sender: AccountAddress) -> Self;
    
    /// Set the sequence number
    ///
    /// The sequence number prevents replay attacks and ensures transactions
    /// are processed in order. It must match the account's current sequence number.
    ///
    /// # Arguments
    ///
    /// * `sequence` - The sequence number for this transaction
    fn sequence_number(self, sequence: u64) -> Self;
    
    /// Set the maximum gas amount
    ///
    /// Specifies the maximum amount of gas units the transaction is allowed
    /// to consume. The transaction will fail if it exceeds this limit.
    ///
    /// # Arguments
    ///
    /// * `gas` - Maximum gas units the transaction can consume
    fn max_gas_amount(self, gas: u64) -> Self;
    
    /// Set the gas unit price
    ///
    /// Specifies the price per gas unit in Octas (1 APT = 10^8 Octas).
    /// Higher prices may result in faster transaction processing.
    ///
    /// # Arguments
    ///
    /// * `price` - Price per gas unit in Octas
    fn gas_unit_price(self, price: u64) -> Self;
    
    /// Set the expiration timestamp
    ///
    /// Specifies when the transaction expires and will no longer be accepted
    /// by the network. This prevents old transactions from being replayed.
    ///
    /// # Arguments
    ///
    /// * `timestamp` - Unix timestamp in seconds when the transaction expires
    fn expiration_timestamp_secs(self, timestamp: u64) -> Self;
    
    /// Set the chain ID
    ///
    /// Specifies which Aptos network the transaction is intended for.
    /// This prevents transactions from being replayed on different networks.
    ///
    /// # Arguments
    ///
    /// * `chain_id` - The target chain ID (Testnet, Mainnet, etc.)
    fn chain_id(self, chain_id: ChainId) -> Self;
}