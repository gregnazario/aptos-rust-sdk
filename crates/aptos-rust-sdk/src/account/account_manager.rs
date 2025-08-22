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
//! - **Multiple Key Types**: Supports Ed25519 and secp256k1 cryptography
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

use crate::{account::{AccountError, AccountManagementError, AccountResult, ErrorContext, MultiKeyAccount, PrivateKeyError, Secp256k1Account, SingleKeyAccount, WithContext}, validation::KeyValidator};
use aptos_crypto::{
    ed25519::Ed25519PrivateKey, 
    ed25519::Ed25519PublicKey,
    secp256k1_ecdsa::PrivateKey as Secp256k1PrivateKey,
    Uniform
};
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
                PrivateKeyError::GenerationFailed {
                    reason: validation.errors.join(", ")
                }
            ));
        }
        
        SingleKeyAccount::from_private_key(private_key)
            .map_err(|e| AccountError::Management(
                AccountManagementError::CreationFailed {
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
                PrivateKeyError::InvalidFormat {
                    reason: validation.errors.join(", ")
                }
            ));
        }
        
        SingleKeyAccount::from_private_key(private_key)
            .map_err(|e| AccountError::Management(
                AccountManagementError::CreationFailed {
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
                PrivateKeyError::InvalidFormat {
                    reason: "Private key hex string cannot be empty".to_string()
                }
            ));
        }
        
        let private_key_bytes = hex::decode(private_key_hex.trim_start_matches("0x"))
            .map_err(|e| AccountError::PrivateKey(
                PrivateKeyError::DeserializationFailed {
                    reason: format!("Invalid hex string: {}", e)
                }
            ))?;
        
        // Validate key bytes before creating private key
        let validation = KeyValidator::validate_ed25519_private_key(&private_key_bytes);
        if !validation.is_valid {
            return Err(AccountError::PrivateKey(
                PrivateKeyError::InvalidFormat {
                    reason: validation.errors.join(", ")
                }
            ));
        }
            
        let private_key = Ed25519PrivateKey::try_from(private_key_bytes.as_slice())
            .map_err(|e| AccountError::PrivateKey(
                PrivateKeyError::DeserializationFailed {
                    reason: format!("Invalid private key bytes: {}", e)
                }
            ))?;
            
        self.single_key_account_from_private_key(private_key)
            .with_context(context)
    }
    
    /// Generate a new multi-key account with randomly generated Ed25519 private keys
    ///
    /// Creates a new multi-key account with `num_keys` randomly generated Ed25519 private keys
    /// that requires `threshold` signatures to authorize transactions.
    ///
    /// # Arguments
    ///
    /// * `num_keys` - Number of private keys to generate (1-32)
    /// * `threshold` - Number of signatures required (1 <= threshold <= num_keys)
    ///
    /// # Returns
    ///
    /// Returns `Ok(MultiKeyAccount)` on success, or an [`AccountError`] if:
    /// - Invalid parameters (threshold > num_keys, etc.)
    /// - Key generation fails
    /// - Account creation fails
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use aptos_rust_sdk::account::AccountManager;
    ///
    /// let manager = AccountManager::new();
    ///
    /// // Create a 2-of-3 multi-key account
    /// let multi_account = manager.generate_multi_key_account(3, 2).unwrap();
    /// println!("Multi-key account address: {:?}", multi_account.address());
    /// println!("Threshold: {}, Total keys: {}", 
    ///     multi_account.threshold(), multi_account.key_count());
    /// ```
    pub fn generate_multi_key_account(
        &self,
        num_keys: usize,
        threshold: u8,
    ) -> AccountResult<MultiKeyAccount> {
        let context = ErrorContext::new("generate_multi_key_account")
            .with_info("num_keys", num_keys.to_string().as_str())
            .with_info("threshold", threshold.to_string().as_str());

        if num_keys == 0 {
            return Err(AccountError::Validation {
                message: "Number of keys must be at least 1".to_string(),
            });
        }

        if num_keys > 32 {
            return Err(AccountError::Validation {
                message: "Number of keys cannot exceed 32 (protocol limitation)".to_string(),
            });
        }

        if threshold == 0 {
            return Err(AccountError::Validation {
                message: "Threshold must be at least 1".to_string(),
            });
        }

        if threshold as usize > num_keys {
            return Err(AccountError::Validation {
                message: format!(
                    "Threshold ({}) cannot exceed number of keys ({})",
                    threshold,
                    num_keys
                ),
            });
        }

        // Generate private keys
        let mut private_keys = Vec::with_capacity(num_keys);
        for i in 0..num_keys {
            let private_key = Ed25519PrivateKey::generate(&mut OsRng);
            
            // Validate the generated private key
            let key_bytes = private_key.to_bytes();
            let validation = KeyValidator::validate_ed25519_private_key(&key_bytes);
            if !validation.is_valid {
                return Err(AccountError::PrivateKey(
                    PrivateKeyError::GenerationFailed {
                        reason: format!("Key {} generation failed: {}", i, validation.errors.join(", "))
                    }
                ));
            }
            
            private_keys.push(private_key);
        }

        MultiKeyAccount::new(private_keys, threshold)
            .with_context(context)
    }

    /// Create a multi-key account from existing Ed25519 private keys
    ///
    /// Creates a multi-key account from provided Ed25519 private keys with the specified threshold.
    ///
    /// # Arguments
    ///
    /// * `private_keys` - Vector of Ed25519 private keys
    /// * `threshold` - Number of signatures required
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use aptos_rust_sdk::account::AccountManager;
    /// use aptos_crypto::{ed25519::Ed25519PrivateKey, Uniform};
    ///
    /// let manager = AccountManager::new();
    /// 
    /// let key1 = Ed25519PrivateKey::generate(&mut rand::thread_rng());
    /// let key2 = Ed25519PrivateKey::generate(&mut rand::thread_rng());
    /// let key3 = Ed25519PrivateKey::generate(&mut rand::thread_rng());
    ///
    /// let multi_account = manager.multi_key_account_from_private_keys(
    ///     vec![key1, key2, key3], 
    ///     2
    /// ).unwrap();
    /// ```
    pub fn multi_key_account_from_private_keys(
        &self,
        private_keys: Vec<Ed25519PrivateKey>,
        threshold: u8,
    ) -> AccountResult<MultiKeyAccount> {
        let context = ErrorContext::new("multi_key_account_from_private_keys")
            .with_info("num_keys", private_keys.len().to_string().as_str())
            .with_info("threshold", threshold.to_string().as_str());

        MultiKeyAccount::new(private_keys, threshold)
            .with_context(context)
    }

    /// Create a multi-key account from hex-encoded private keys
    ///
    /// Creates a multi-key account from hex-encoded private key strings.
    ///
    /// # Arguments
    ///
    /// * `private_key_hexs` - Vector of hex-encoded private key strings
    /// * `threshold` - Number of signatures required
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use aptos_rust_sdk::account::AccountManager;
    ///
    /// let manager = AccountManager::new();
    /// 
    /// let hex_keys = vec![
    ///     "a11ce8b6a4d9c8e2d45e8d1234567890abcdef1234567890abcdef1234567890",
    ///     "b22df9c7b5e0d9f3e56f9e2345678901bcdef2345678901bcdef2345678901a1",
    /// ];
    ///
    /// let multi_account = manager.multi_key_account_from_hex_keys(hex_keys, 2).unwrap();
    /// ```
    pub fn multi_key_account_from_hex_keys(
        &self,
        private_key_hexs: Vec<&str>,
        threshold: u8,
    ) -> AccountResult<MultiKeyAccount> {
        let context = ErrorContext::new("multi_key_account_from_hex_keys")
            .with_info("num_keys", &private_key_hexs.len().to_string())
            .with_info("threshold", &threshold.to_string());

        let mut private_keys = Vec::with_capacity(private_key_hexs.len());

        for (i, hex_key) in private_key_hexs.iter().enumerate() {
            if hex_key.is_empty() {
                return Err(AccountError::PrivateKey(
                    PrivateKeyError::InvalidFormat {
                        reason: format!("Private key {} cannot be empty", i),
                    }
                ));
            }

            let private_key_bytes = hex::decode(hex_key.trim_start_matches("0x"))
                .map_err(|e| AccountError::PrivateKey(
                    PrivateKeyError::DeserializationFailed {
                        reason: format!("Invalid hex string for key {}: {}", i, e),
                    }
                ))?;

            // Validate key bytes
            let validation = KeyValidator::validate_ed25519_private_key(&private_key_bytes);
            if !validation.is_valid {
                return Err(AccountError::PrivateKey(
                    PrivateKeyError::InvalidFormat {
                        reason: format!("Key {} validation failed: {}", i, validation.errors.join(", ")),
                    }
                ));
            }

            let private_key = Ed25519PrivateKey::try_from(private_key_bytes.as_slice())
                .map_err(|e| AccountError::PrivateKey(
                    PrivateKeyError::DeserializationFailed {
                        reason: format!("Invalid private key bytes for key {}: {}", i, e),
                    }
                ))?;

            private_keys.push(private_key);
        }

        MultiKeyAccount::new(private_keys, threshold)
            .with_context(context)
    }

    /// Create a watch-only multi-key account from public keys
    ///
    /// Creates a multi-key account that can verify signatures but cannot sign.
    /// Useful for monitoring or external signature verification.
    ///
    /// # Arguments
    ///
    /// * `public_keys` - Vector of Ed25519 public keys
    /// * `threshold` - Number of signatures required for verification
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use aptos_rust_sdk::account::AccountManager;
    /// use aptos_crypto::ed25519::Ed25519PublicKey;
    ///
    /// let manager = AccountManager::new();
    /// 
    /// let pub_keys = vec![/* your public keys */];
    /// let watch_account = manager.multi_key_watch_account(pub_keys, 2).unwrap();
    /// 
    /// assert!(!watch_account.can_sign()); // Cannot sign
    /// // Can still verify signatures though
    /// ```
    pub fn multi_key_watch_account(
        &self,
        public_keys: Vec<Ed25519PublicKey>,
        threshold: u8,
    ) -> AccountResult<MultiKeyAccount> {
        let context = ErrorContext::new("multi_key_watch_account")
            .with_info("num_keys", &public_keys.len().to_string())
            .with_info("threshold", &threshold.to_string());

        MultiKeyAccount::from_public_keys(public_keys, threshold)
            .with_context(context)
    }

    /// Generate a new random secp256k1 account
    ///
    /// Creates a new account with a randomly generated secp256k1 private key using
    /// cryptographically secure randomness from the operating system. This account
    /// type is compatible with Ethereum and Bitcoin ecosystems.
    ///
    /// # Security
    ///
    /// - Uses `OsRng` for cryptographically secure random number generation
    /// - Validates the generated private key for known weak patterns
    /// - Ensures the key meets secp256k1 curve requirements
    ///
    /// # Returns
    ///
    /// Returns `Ok(Secp256k1Account)` on success, or an [`AccountError`] if:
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
    /// let account = manager.generate_secp256k1_account().unwrap();
    ///
    /// println!("Generated secp256k1 account address: {:?}", account.address());
    /// println!("Authentication key: {:?}", account.auth_key());
    /// ```
    ///
    /// # Cross-chain Compatibility
    ///
    /// The generated keys are compatible with:
    /// - Ethereum wallets and tooling
    /// - Bitcoin key derivation methods
    /// - Standard ECDSA signature verification
    pub fn generate_secp256k1_account(&self) -> AccountResult<Secp256k1Account> {
        let context = ErrorContext::new("generate_secp256k1_account");
        
        let private_key = Secp256k1PrivateKey::generate(&mut OsRng);
        
        // Validate the generated private key
        let key_bytes = private_key.to_bytes();
        let validation = KeyValidator::validate_secp256k1_private_key(&key_bytes);
        if !validation.is_valid {
            return Err(AccountError::PrivateKey(
                PrivateKeyError::GenerationFailed {
                    reason: validation.errors.join(", ")
                }
            ));
        }
        
        Secp256k1Account::from_private_key(private_key)
            .with_context(context)
    }
    
    /// Create a secp256k1 account from an existing private key
    ///
    /// Creates an account from a provided secp256k1 private key. This is useful when
    /// you already have a private key from another source (e.g., imported from
    /// Ethereum wallets, derived from a seed phrase, or loaded from secure storage).
    ///
    /// # Arguments
    ///
    /// * `private_key` - A valid secp256k1 private key to create the account from
    ///
    /// # Security
    ///
    /// - Validates the private key before use to ensure it's not weak or malformed
    /// - Checks key compliance with secp256k1 curve requirements
    /// - Provides detailed error information if validation fails
    ///
    /// # Returns
    ///
    /// Returns `Ok(Secp256k1Account)` on success, or an [`AccountError`] if:
    /// - The private key fails validation (wrong curve, invalid point, etc.)
    /// - Account creation from the key fails
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use aptos_rust_sdk::account::AccountManager;
    /// use aptos_crypto::{secp256k1_ecdsa::PrivateKey, Uniform};
    /// use rand::rngs::OsRng;
    ///
    /// let manager = AccountManager::new();
    /// let private_key = PrivateKey::generate(&mut OsRng);
    /// let account = manager.secp256k1_account_from_private_key(private_key).unwrap();
    /// ```
    pub fn secp256k1_account_from_private_key(
        &self,
        private_key: Secp256k1PrivateKey
    ) -> AccountResult<Secp256k1Account> {
        let context = ErrorContext::new("secp256k1_account_from_private_key");
        
        // Validate the provided private key
        let key_bytes = private_key.to_bytes();
        let validation = KeyValidator::validate_secp256k1_private_key(&key_bytes);
        if !validation.is_valid {
            return Err(AccountError::PrivateKey(
                PrivateKeyError::InvalidFormat {
                    reason: validation.errors.join(", ")
                }
            ));
        }
        
        Secp256k1Account::from_private_key(private_key)
            .with_context(context)
    }
    
    /// Create a secp256k1 account from a private key hex string
    ///
    /// Creates an account from a hexadecimal string representation of a secp256k1
    /// private key. This is the most common way to import secp256k1 accounts from 
    /// external sources like Ethereum wallets, configuration files, or user input.
    ///
    /// # Arguments
    ///
    /// * `private_key_hex` - A hexadecimal string representing the private key.
    ///   Can optionally start with "0x". Must be exactly 64 hex characters
    ///   (32 bytes) for secp256k1.
    ///
    /// # Validation
    ///
    /// The method performs comprehensive validation:
    /// - Checks that the input is not empty
    /// - Validates hex string format and decoding
    /// - Ensures the decoded bytes have the correct length for secp256k1 (32 bytes)
    /// - Validates the key is not weak (all zeros, all ones, invalid curve points)
    ///
    /// # Returns
    ///
    /// Returns `Ok(Secp256k1Account)` on success, or an [`AccountError`] if:
    /// - The hex string is empty or invalid
    /// - The hex string doesn't decode to valid bytes
    /// - The decoded bytes don't represent a valid secp256k1 private key
    /// - The key fails security validation
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use aptos_rust_sdk::account::AccountManager;
    ///
    /// let manager = AccountManager::new();
    ///
    /// // With 0x prefix (Ethereum style)
    /// let hex_key = "0x4c0883a6b6d9e55b0e23b8b1e3c47b23a4e6f5d8c9b0a1e2f3d4c5b6a7980123";
    /// let account = manager.secp256k1_account_from_hex(hex_key).unwrap();
    ///
    /// // Without 0x prefix
    /// let hex_key = "4c0883a6b6d9e55b0e23b8b1e3c47b23a4e6f5d8c9b0a1e2f3d4c5b6a7980123";
    /// let account = manager.secp256k1_account_from_hex(hex_key).unwrap();
    /// ```
    ///
    /// # Cross-chain Compatibility
    ///
    /// This method accepts private keys in the same format used by:
    /// - MetaMask and other Ethereum wallets
    /// - Bitcoin Core and other Bitcoin tools
    /// - Standard secp256k1 implementations
    pub fn secp256k1_account_from_hex(
        &self,
        private_key_hex: &str
    ) -> AccountResult<Secp256k1Account> {
        let context = ErrorContext::new("secp256k1_account_from_hex")
            .with_info("input_hex", private_key_hex);
        
        // Validate hex string format
        if private_key_hex.is_empty() {
            return Err(AccountError::PrivateKey(
                PrivateKeyError::InvalidFormat {
                    reason: "Private key hex string cannot be empty".to_string()
                }
            ));
        }
        
        let private_key_bytes = hex::decode(private_key_hex.trim_start_matches("0x"))
            .map_err(|e| AccountError::PrivateKey(
                PrivateKeyError::DeserializationFailed {
                    reason: format!("Invalid hex string: {}", e)
                }
            ))?;
        
        // Validate key bytes before creating private key
        let validation = KeyValidator::validate_secp256k1_private_key(&private_key_bytes);
        if !validation.is_valid {
            return Err(AccountError::PrivateKey(
                PrivateKeyError::InvalidFormat {
                    reason: validation.errors.join(", ")
                }
            ));
        }
            
        let private_key = Secp256k1PrivateKey::try_from(private_key_bytes.as_slice())
            .map_err(|e| AccountError::PrivateKey(
                PrivateKeyError::DeserializationFailed {
                    reason: format!("Invalid secp256k1 private key bytes: {:?}", e)
                }
            ))?;
            
        self.secp256k1_account_from_private_key(private_key)
            .with_context(context)
    }

    // Future methods to add:
    // - derive_account_from_path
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
    
    #[test]
    fn test_generate_secp256k1_account() {
        let manager = AccountManager::new();
        let account = manager.generate_secp256k1_account().unwrap();
        
        // Verify we can get basic account info
        let _address = account.address();
        let _auth_key = account.auth_key();
        assert!(account.can_sign());
    }
    
    #[test]
    fn test_secp256k1_account_from_hex() {
        let manager = AccountManager::new();
        // Use a known test secp256k1 private key (32 bytes)
        let test_private_key = "0x4c0883a6b6d9e55b0e23b8b1e3c47b23a4e6f5d8c9b0a1e2f3d4c5b6a7980123";
        
        let account = manager.secp256k1_account_from_hex(test_private_key).unwrap();
        let _address = account.address();
        assert!(account.can_sign());
    }
    
    #[test]
    fn test_secp256k1_account_from_private_key() {
        let manager = AccountManager::new();
        let private_key = Secp256k1PrivateKey::generate(&mut OsRng);
        
        let account = manager.secp256k1_account_from_private_key(private_key).unwrap();
        let _address = account.address();
        assert!(account.can_sign());
    }
    
    #[test]
    fn test_secp256k1_account_signing_and_verification() {
        let manager = AccountManager::new();
        let account = manager.generate_secp256k1_account().unwrap();
        
        let message = b"test secp256k1 message";
        let signature = account.sign_message(message).unwrap();
        let is_valid = account.verify_signature(message, &signature).unwrap();
        assert!(is_valid);
        
        // Test with wrong message
        let is_valid = account.verify_signature(b"wrong message", &signature).unwrap();
        assert!(!is_valid);
    }
    
    #[test]
    fn test_secp256k1_vs_ed25519_addresses() {
        let manager = AccountManager::new();
        
        // Generate both types of accounts
        let ed25519_account = manager.generate_single_key_account().unwrap();
        let secp256k1_account = manager.generate_secp256k1_account().unwrap();
        
        // They should have different addresses (extremely high probability)
        assert_ne!(ed25519_account.address(), secp256k1_account.address());
    }
}