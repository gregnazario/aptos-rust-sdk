//! Account management utilities for creating and managing Aptos accounts
//!
//! This module provides the [`AccountManager`] which serves as the primary interface
//! for creating and managing Aptos accounts. It includes comprehensive error handling,
//! input validation, and support for multiple key types and authentication schemes.
//!
//! # Features
//!
//! - **Secure Key Generation**: Uses cryptographically secure random number generation
//! - **Input Validation**: Validates all inputs before processing
//! - **Error Recovery**: Provides detailed error information and recovery suggestions
//! - **Multiple Key Types**: Supports Ed25519 (with secp256k1 planned)
//! - **Flexible Input**: Create accounts from raw keys, hex strings, or derivation paths
//!
//! # Examples
//!
//! ```rust,no_run
//! use aptos_rust_sdk::account::AccountManager;
//!
//! // Create a new manager
//! let manager = AccountManager::new();
//!
//! // Generate a random account
//! let account = manager.generate_single_key_account().unwrap();
//!
//! // Create account from hex private key
//! let hex_key = "a11ce8b6a4d9c8e2d45e8d1234567890abcdef1234567890abcdef1234567890";
//! let account = manager.single_key_account_from_hex(hex_key).unwrap();
//! ```

use super::{SingleKeyAccount, AccountError, AccountResult, WithContext, ErrorContext};
use crate::validation::KeyValidator;
use aptos_crypto::{ed25519::Ed25519PrivateKey, Uniform};
use aptos_rust_sdk_types::AptosResult;
use rand::rngs::OsRng;

/// Central manager for account creation and management operations
///
/// The `AccountManager` provides a high-level interface for creating and managing
/// Aptos accounts with comprehensive error handling and validation. It abstracts
/// the complexity of key generation, validation, and account creation while
/// providing detailed error information for debugging and recovery.
///
/// # Design Principles
///
/// - **Security First**: All operations validate inputs and use secure randomness
/// - **Error Transparency**: Detailed error types with context and recovery suggestions
/// - **Type Safety**: Strong typing prevents misuse and catches errors at compile time
/// - **Extensibility**: Designed to support future authentication schemes
///
/// # Future Enhancements
///
/// - Key derivation from mnemonic phrases
/// - Multi-key account support
/// - Keyless authentication
/// - Account key rotation
/// - Hardware wallet integration
///
/// # Examples
///
/// ```rust,no_run
/// use aptos_rust_sdk::account::{AccountManager, Account};
///
/// let manager = AccountManager::new();
///
/// // Generate a new account
/// let account = manager.generate_single_key_account().unwrap();
/// println!("New account address: {:?}", account.address());
///
/// // Create from existing key
/// let hex_key = "a11ce8b6a4d9c8e2d45e8d1234567890abcdef1234567890abcdef1234567890";
/// let account = manager.single_key_account_from_hex(hex_key).unwrap();
/// println!("Imported account address: {:?}", account.address());
/// ```
#[derive(Debug, Clone)]
pub struct AccountManager {
    // Future: Add caching, key derivation paths, configuration options
}

impl AccountManager {
    /// Create a new AccountManager instance
    ///
    /// Creates a new account manager with default configuration. The manager
    /// is lightweight and can be cloned safely for use across multiple threads.
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use aptos_rust_sdk::account::AccountManager;
    ///
    /// let manager = AccountManager::new();
    /// ```
    pub fn new() -> Self {
        Self {}
    }
    
    /// Generate a new random single-key account using Ed25519 cryptography
    ///
    /// Creates a new account with a randomly generated Ed25519 private key using
    /// cryptographically secure randomness from the operating system. The private
    /// key is validated before account creation to ensure it meets security requirements.
    ///
    /// # Security
    ///
    /// - Uses `OsRng` for cryptographically secure random number generation
    /// - Validates the generated private key for known weak patterns
    /// - Ensures the key length and format are correct for Ed25519
    ///
    /// # Returns
    ///
    /// Returns `Ok(SingleKeyAccount)` on success, or an [`AccountError`] if:
    /// - Random key generation fails
    /// - The generated key fails validation (extremely rare)
    /// - Account creation from the key fails
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use aptos_rust_sdk::account::{AccountManager, Account};
    ///
    /// let manager = AccountManager::new();
    /// let account = manager.generate_single_key_account().unwrap();
    ///
    /// println!("Generated account address: {:?}", account.address());
    /// println!("Authentication key: {:?}", account.auth_key());
    /// ```
    ///
    /// # Error Recovery
    ///
    /// If this method fails due to entropy issues, try:
    /// - Ensuring the system has sufficient entropy
    /// - Checking that the RNG is not being interfered with
    /// - Retrying the operation (failures should be extremely rare)
    pub fn generate_single_key_account(&self) -> AccountResult<SingleKeyAccount> {
        let context = ErrorContext::new("generate_single_key_account");
        
        let private_key = Ed25519PrivateKey::generate(&mut OsRng);
        
        // Validate the generated private key
        let key_bytes = private_key.to_bytes();
        let validation = KeyValidator::validate_ed25519_private_key(&key_bytes);
        if !validation.is_valid {
            return Err(AccountError::PrivateKey(
                super::PrivateKeyError::GenerationFailed {
                    reason: validation.errors.join(", ")
                }
            ));
        }
        
        SingleKeyAccount::from_private_key(private_key)
            .map_err(|e| AccountError::Management(
                super::AccountManagementError::CreationFailed {
                    reason: e.to_string()
                }
            ))
            .with_context(context)
    }
    
    /// Create a single-key account from an existing Ed25519 private key
    ///
    /// Creates an account from a provided Ed25519 private key. This is useful when
    /// you already have a private key from another source (e.g., imported from
    /// another wallet, derived from a seed phrase, or loaded from secure storage).
    ///
    /// # Arguments
    ///
    /// * `private_key` - A valid Ed25519 private key to create the account from
    ///
    /// # Security
    ///
    /// - Validates the private key before use to ensure it's not weak or malformed
    /// - Checks key length and format compliance with Ed25519 standards
    /// - Provides detailed error information if validation fails
    ///
    /// # Returns
    ///
    /// Returns `Ok(SingleKeyAccount)` on success, or an [`AccountError`] if:
    /// - The private key fails validation (wrong length, all zeros, etc.)
    /// - Account creation from the key fails
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use aptos_rust_sdk::account::AccountManager;
    /// use aptos_crypto::{ed25519::Ed25519PrivateKey, Uniform};
    /// use rand::rngs::OsRng;
    ///
    /// let manager = AccountManager::new();
    /// let private_key = Ed25519PrivateKey::generate(&mut OsRng);
    /// let account = manager.single_key_account_from_private_key(private_key).unwrap();
    /// ```
    pub fn single_key_account_from_private_key(
        &self, 
        private_key: Ed25519PrivateKey
    ) -> AccountResult<SingleKeyAccount> {
        let context = ErrorContext::new("single_key_account_from_private_key");
        
        // Validate the provided private key
        let key_bytes = private_key.to_bytes();
        let validation = KeyValidator::validate_ed25519_private_key(&key_bytes);
        if !validation.is_valid {
            return Err(AccountError::PrivateKey(
                super::PrivateKeyError::InvalidFormat {
                    reason: validation.errors.join(", ")
                }
            ));
        }
        
        SingleKeyAccount::from_private_key(private_key)
            .map_err(|e| AccountError::Management(
                super::AccountManagementError::CreationFailed {
                    reason: e.to_string()
                }
            ))
            .with_context(context)
    }
    
    /// Create a single-key account from a private key hex string
    ///
    /// Creates an account from a hexadecimal string representation of an Ed25519
    /// private key. This is the most common way to import accounts from external
    /// sources like configuration files, user input, or other wallets.
    ///
    /// # Arguments
    ///
    /// * `private_key_hex` - A hexadecimal string representing the private key.
    ///   Can optionally start with "0x". Must be exactly 64 hex characters
    ///   (32 bytes) for Ed25519.
    ///
    /// # Validation
    ///
    /// The method performs comprehensive validation:
    /// - Checks that the input is not empty
    /// - Validates hex string format and decoding
    /// - Ensures the decoded bytes have the correct length for Ed25519 (32 bytes)
    /// - Validates the key is not weak (all zeros, all ones, low entropy patterns)
    ///
    /// # Returns
    ///
    /// Returns `Ok(SingleKeyAccount)` on success, or an [`AccountError`] if:
    /// - The hex string is empty or invalid
    /// - The hex string doesn't decode to valid bytes
    /// - The decoded bytes don't represent a valid Ed25519 private key
    /// - The key fails security validation
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use aptos_rust_sdk::account::AccountManager;
    ///
    /// let manager = AccountManager::new();
    ///
    /// // With 0x prefix
    /// let hex_key = "0xa11ce8b6a4d9c8e2d45e8d1234567890abcdef1234567890abcdef1234567890";
    /// let account = manager.single_key_account_from_hex(hex_key).unwrap();
    ///
    /// // Without 0x prefix
    /// let hex_key = "a11ce8b6a4d9c8e2d45e8d1234567890abcdef1234567890abcdef1234567890";
    /// let account = manager.single_key_account_from_hex(hex_key).unwrap();
    /// ```
    ///
    /// # Common Errors
    ///
    /// - **Empty string**: Provide a valid hex string
    /// - **Invalid hex**: Ensure only hex characters (0-9, a-f, A-F)
    /// - **Wrong length**: Ed25519 keys must be exactly 32 bytes (64 hex chars)
    /// - **Weak key**: Avoid keys with all zeros or obvious patterns
    pub fn single_key_account_from_hex(
        &self,
        private_key_hex: &str
    ) -> AccountResult<SingleKeyAccount> {
        let context = ErrorContext::new("single_key_account_from_hex")
            .with_info("input_hex", private_key_hex);
        
        // Validate hex string format
        if private_key_hex.is_empty() {
            return Err(AccountError::PrivateKey(
                super::PrivateKeyError::InvalidFormat {
                    reason: "Private key hex string cannot be empty".to_string()
                }
            ));
        }
        
        let private_key_bytes = hex::decode(private_key_hex.trim_start_matches("0x"))
            .map_err(|e| AccountError::PrivateKey(
                super::PrivateKeyError::DeserializationFailed {
                    reason: format!("Invalid hex string: {}", e)
                }
            ))?;
        
        // Validate key bytes before creating private key
        let validation = KeyValidator::validate_ed25519_private_key(&private_key_bytes);
        if !validation.is_valid {
            return Err(AccountError::PrivateKey(
                super::PrivateKeyError::InvalidFormat {
                    reason: validation.errors.join(", ")
                }
            ));
        }
            
        let private_key = Ed25519PrivateKey::try_from(private_key_bytes.as_slice())
            .map_err(|e| AccountError::PrivateKey(
                super::PrivateKeyError::DeserializationFailed {
                    reason: format!("Invalid private key bytes: {}", e)
                }
            ))?;
            
        self.single_key_account_from_private_key(private_key)
            .with_context(context)
    }
    
    // Future methods to add:
    // - derive_account_from_path
    // - create_multi_key_account
    // - create_keyless_account
    // - rotate_account_key
}

impl Default for AccountManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::Account;
    
    #[test]
    fn test_generate_single_key_account() {
        let manager = AccountManager::new();
        let account = manager.generate_single_key_account().unwrap();
        
        // Verify we can get basic account info
        let _address = account.address();
        let _auth_key = account.auth_key();
    }
    
    #[test]
    fn test_single_key_account_from_hex() {
        let manager = AccountManager::new();
        // Use a known test private key
        let test_private_key = "0x4aeeeb3f286caa91984d4a16d424786c7aa26947050b00e84ab7033f2aab0c2d";
        
        let account = manager.single_key_account_from_hex(test_private_key).unwrap();
        let _address = account.address();
    }
}