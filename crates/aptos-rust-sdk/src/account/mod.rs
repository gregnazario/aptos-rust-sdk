//! Account management module for the Aptos Rust SDK
//! 
//! This module provides comprehensive account management capabilities with enhanced
//! error handling, validation, and recovery mechanisms. It supports multiple
//! authentication schemes and provides a unified interface for account operations.
//!
//! # Features
//!
//! - **Account Creation**: Generate new accounts with Ed25519 and secp256k1 keys
//! - **Key Management**: Secure key derivation, storage, and rotation
//! - **Authentication**: Single-key and multi-key authentication schemes
//! - **Transaction Signing**: Sign and verify transactions with type safety
//! - **Error Handling**: Comprehensive error types with recovery suggestions
//! - **Validation**: Input validation for addresses, keys, and parameters
//!
//! # Examples
//!
//! ## Creating a new account
//!
//! ```rust,no_run
//! use aptos_rust_sdk::account::AccountManager;
//!
//! let manager = AccountManager::new();
//! let account = manager.generate_single_key_account().unwrap();
//! let address = account.address();
//! ```
//!
//! ## Creating account from private key
//!
//! ```rust,no_run
//! use aptos_rust_sdk::account::AccountManager;
//!
//! let manager = AccountManager::new();
//! let hex_key = "a11ce8b6a4d9c8e2d45e8d1234567890abcdef1234567890abcdef1234567890";
//! let account = manager.single_key_account_from_hex(hex_key).unwrap();
//! ```
//!
//! ## Signing and verifying messages
//!
//! ```rust,no_run
//! use aptos_rust_sdk::account::{AccountManager, Account};
//!
//! let manager = AccountManager::new();
//! let account = manager.generate_single_key_account().unwrap();
//! 
//! let message = b"Hello, Aptos!";
//! let signature = account.sign_message(message).unwrap();
//! let is_valid = account.verify_signature(message, &signature).unwrap();
//! assert!(is_valid);
//! ```

pub mod account_manager;
pub mod single_key;
pub mod multi_key;
pub mod secp256k1_key;
pub mod errors;

#[cfg(test)]
mod integration_tests;

pub use account_manager::AccountManager;
pub use single_key::SingleKeyAccount;
pub use multi_key::MultiKeyAccount;
pub use secp256k1_key::Secp256k1Account;
pub use errors::*;

use aptos_rust_sdk_types::api_types::address::AccountAddress;
use aptos_rust_sdk_types::api_types::transaction_authenticator::AuthenticationKey;
use aptos_rust_sdk_types::AptosResult;

/// Core trait for all account types in the Aptos ecosystem
///
/// This trait provides a unified interface for account operations across different
/// authentication schemes (single-key, multi-key, keyless). All account types must
/// implement this trait to be compatible with the SDK's transaction signing and
/// verification systems.
///
/// # Implementation Notes
///
/// - Implementations should handle cryptographic operations securely
/// - Error handling should use the comprehensive error types provided
/// - Signature verification should validate against the account's public key(s)
/// - Address derivation should be deterministic and consistent
///
/// # Examples
///
/// ```rust,no_run
/// use aptos_rust_sdk::account::{Account, AccountManager};
///
/// let manager = AccountManager::new();
/// let account = manager.generate_single_key_account().unwrap();
///
/// // Get account information
/// let address = account.address();
/// let auth_key = account.auth_key();
///
/// // Sign and verify a message
/// let message = b"test message";
/// let signature = account.sign_message(message).unwrap();
/// let is_valid = account.verify_signature(message, &signature).unwrap();
/// assert!(is_valid);
/// ```
pub trait Account {
    /// Get the account's 32-byte address
    ///
    /// The address is derived from the account's authentication key and uniquely
    /// identifies the account on the Aptos blockchain. This is a deterministic
    /// operation that will always return the same address for the same account.
    ///
    /// # Returns
    ///
    /// The account's [`AccountAddress`] which can be used in transactions and queries.
    fn address(&self) -> AccountAddress;
    
    /// Get the authentication key for this account
    ///
    /// The authentication key is used to derive the account address and verify
    /// ownership of the account. For single-key accounts, this is derived from
    /// the public key. For multi-key accounts, it's derived from the combined
    /// public keys and threshold.
    ///
    /// # Returns
    ///
    /// The account's [`AuthenticationKey`] used for address derivation and verification.
    fn auth_key(&self) -> AuthenticationKey;
    
    /// Sign a message with this account's private key(s)
    ///
    /// Creates a cryptographic signature over the provided message using the
    /// account's private key(s). The signature can later be verified using
    /// [`verify_signature`](Self::verify_signature).
    ///
    /// # Arguments
    ///
    /// * `message` - The raw bytes to sign. For transactions, this should be
    ///   the serialized transaction data.
    ///
    /// # Returns
    ///
    /// A vector of bytes representing the signature, or an error if signing fails.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The private key is invalid or corrupted
    /// - The signing operation fails
    /// - The message is too large for the signature scheme
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use aptos_rust_sdk::account::{Account, AccountManager};
    ///
    /// let manager = AccountManager::new();
    /// let account = manager.generate_single_key_account().unwrap();
    /// let signature = account.sign_message(b"Hello, Aptos!").unwrap();
    /// ```
    fn sign_message(&self, message: &[u8]) -> AptosResult<Vec<u8>>;
    
    /// Verify a signature against this account's public key(s)
    ///
    /// Verifies that the provided signature was created by this account's private
    /// key(s) over the given message. This is the counterpart to [`sign_message`](Self::sign_message).
    ///
    /// # Arguments
    ///
    /// * `message` - The original message that was signed
    /// * `signature` - The signature bytes to verify
    ///
    /// # Returns
    ///
    /// `Ok(true)` if the signature is valid, `Ok(false)` if invalid, or an error
    /// if verification cannot be performed.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The signature format is invalid
    /// - The public key is corrupted
    /// - The verification algorithm fails
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use aptos_rust_sdk::account::{Account, AccountManager};
    ///
    /// let manager = AccountManager::new();
    /// let account = manager.generate_single_key_account().unwrap();
    /// 
    /// let message = b"Hello, Aptos!";
    /// let signature = account.sign_message(message).unwrap();
    /// let is_valid = account.verify_signature(message, &signature).unwrap();
    /// assert!(is_valid);
    /// ```
    fn verify_signature(&self, message: &[u8], signature: &[u8]) -> AptosResult<bool>;
}