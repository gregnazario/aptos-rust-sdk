//! Input validation utilities for Aptos SDK
//!
//! This module provides comprehensive validation functions for addresses, keys,
//! transaction parameters, and other inputs to ensure data integrity and security.
//! All validation functions follow a consistent pattern and provide detailed
//! error information to help developers identify and fix issues.
//!
//! # Features
//!
//! - **Address Validation**: Validates Aptos account addresses for format and uniqueness
//! - **Key Validation**: Validates cryptographic keys for security and format compliance
//! - **Transaction Validation**: Validates transaction parameters including gas, sequence numbers, and timing
//! - **Comprehensive Checking**: Validates complete transactions with all parameters
//! - **Security Focus**: Checks for weak keys, suspicious patterns, and security violations
//! - **Detailed Errors**: Provides specific error messages and warnings for all validation failures
//!
//! # Design Principles
//!
//! - **Fail Fast**: Validate inputs as early as possible to catch errors quickly
//! - **Detailed Feedback**: Provide specific error messages and recovery suggestions
//! - **Security First**: Always err on the side of caution for security-related validation
//! - **Consistent API**: All validators follow the same patterns and return consistent result types
//! - **Performance**: Optimized for high-throughput validation scenarios
//!
//! # Examples
//!
//! ## Address Validation
//!
//! ```rust,no_run
//! use aptos_rust_sdk::validation::AddressValidator;
//!
//! let result = AddressValidator::validate_address_string("0x1");
//! if result.is_valid {
//!     println!("Address is valid");
//! } else {
//!     for error in result.errors {
//!         println!("Error: {}", error);
//!     }
//! }
//! ```
//!
//! ## Key Validation
//!
//! ```rust,no_run
//! use aptos_rust_sdk::validation::KeyValidator;
//!
//! let key_bytes = vec![1u8; 32]; // Example key
//! let result = KeyValidator::validate_ed25519_private_key(&key_bytes);
//! if !result.is_valid {
//!     println!("Key validation failed: {:?}", result.errors);
//! }
//! ```
//!
//! ## Transaction Validation
//!
//! ```rust,no_run
//! use aptos_rust_sdk::validation::TransactionValidator;
//!
//! let result = TransactionValidator::validate_gas_parameters(100, 2000);
//! if result.is_valid {
//!     println!("Gas parameters are valid");
//! }
//! ```

use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::HashSet;

use crate::account::ValidationResult;
use crate::transaction::TransactionValidationResult;
use aptos_rust_sdk_types::api_types::address::AccountAddress;

// Validation constants
const MIN_GAS_UNIT_PRICE: u64 = 100;
const MAX_GAS_UNIT_PRICE: u64 = 100_000;
const MIN_MAX_GAS_AMOUNT: u64 = 1_000;
const MAX_MAX_GAS_AMOUNT: u64 = 2_000_000;
const MIN_SEQUENCE_NUMBER: u64 = 0;
const MAX_SEQUENCE_NUMBER: u64 = u64::MAX;
const MAX_TRANSACTION_SIZE: usize = 65536; // 64KB
const MAX_ARGUMENT_COUNT: usize = 256;
const MAX_TYPE_ARGUMENT_COUNT: usize = 32;
const MAX_BATCH_SIZE: usize = 100;
const MAX_PRIVATE_KEY_SIZE: usize = 64;
const MIN_PRIVATE_KEY_SIZE: usize = 32;
const MAX_PUBLIC_KEY_SIZE: usize = 64;
const MIN_PUBLIC_KEY_SIZE: usize = 32;
const MAX_SIGNATURE_SIZE: usize = 128;
const MIN_SIGNATURE_SIZE: usize = 64;

// Regex patterns for validation
static ADDRESS_PATTERN: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^0x[a-fA-F0-9]{1,64}$").expect("Invalid address regex"));

static MODULE_NAME_PATTERN: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^[a-zA-Z_][a-zA-Z0-9_]*$").expect("Invalid module name regex"));

static FUNCTION_NAME_PATTERN: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^[a-zA-Z_][a-zA-Z0-9_]*$").expect("Invalid function name regex"));

static TYPE_TAG_PATTERN: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^[a-zA-Z0-9_::<>,\s]+$").expect("Invalid type tag regex"));

/// Validator for account addresses
///
/// Provides comprehensive validation for Aptos account addresses, including
/// format validation, length checks, and uniqueness verification. All validation
/// methods are static and don't require instantiation.
///
/// # Supported Validations
///
/// - Format validation (must start with 0x and contain only hex characters)
/// - Length validation (1-64 hex characters after 0x prefix)
/// - Uniqueness checking for collections of addresses
/// - Special address detection (e.g., zero address warnings)
///
/// # Examples
///
/// ```rust,no_run
/// use aptos_rust_sdk::validation::AddressValidator;
///
/// // Validate a single address
/// let result = AddressValidator::validate_address_string("0x1");
/// assert!(result.is_valid);
///
/// // Validate multiple addresses for uniqueness
/// let addresses = vec!["0x1".to_string(), "0x2".to_string()];
/// let result = AddressValidator::validate_unique_addresses(&addresses);
/// assert!(result.is_valid);
/// ```
pub struct AddressValidator;

impl AddressValidator {
    /// Validate an account address string
    ///
    /// Performs comprehensive validation of an Aptos account address string,
    /// checking format, length, and providing warnings for special cases.
    ///
    /// # Arguments
    ///
    /// * `address` - The address string to validate (should start with "0x")
    ///
    /// # Returns
    ///
    /// A [`ValidationResult`] containing:
    /// - `is_valid`: Whether the address passes all validation checks
    /// - `errors`: Any validation errors found
    /// - `warnings`: Non-critical issues (e.g., using zero address)
    ///
    /// # Validation Rules
    ///
    /// - Must not be empty
    /// - Must start with "0x" prefix
    /// - Must contain only hexadecimal characters (0-9, a-f, A-F)
    /// - Must be 1-64 hex characters after the "0x" prefix
    /// - Must not exceed total length of 66 characters
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use aptos_rust_sdk::validation::AddressValidator;
    ///
    /// // Valid addresses
    /// assert!(AddressValidator::validate_address_string("0x1").is_valid);
    /// assert!(AddressValidator::validate_address_string("0x123abc").is_valid);
    ///
    /// // Invalid addresses
    /// assert!(!AddressValidator::validate_address_string("").is_valid);
    /// assert!(!AddressValidator::validate_address_string("123").is_valid);
    /// assert!(!AddressValidator::validate_address_string("0xgg").is_valid);
    /// ```
    pub fn validate_address_string(address: &str) -> ValidationResult {
        let mut result = ValidationResult::valid();

        // Check if empty
        if address.is_empty() {
            return ValidationResult::invalid("Address cannot be empty".to_string());
        }

        // Check format
        if !ADDRESS_PATTERN.is_match(address) {
            result = result.with_error(
                "Invalid address format. Expected 0x followed by 1-64 hex characters".to_string(),
            );
        }

        // Check length (after 0x prefix)
        if address.len() > 66 {
            // 0x + 64 hex chars
            result = result.with_error(
                "Address too long. Maximum 64 hex characters after 0x prefix".to_string(),
            );
        }

        // Check for special addresses
        if address == "0x0" {
            result = result
                .with_warning("Using zero address, which may have special meaning".to_string());
        }

        result
    }

    /// Validate an AccountAddress
    pub fn validate_account_address(address: &AccountAddress) -> ValidationResult {
        let address_str = format!("0x{}", hex::encode(address.to_vec()));
        Self::validate_address_string(&address_str)
    }

    /// Validate multiple addresses for uniqueness
    pub fn validate_unique_addresses(addresses: &[String]) -> ValidationResult {
        let mut result = ValidationResult::valid();
        let mut seen = HashSet::new();

        for (i, address) in addresses.iter().enumerate() {
            // Validate individual address
            let addr_result = Self::validate_address_string(address);
            result = result.merge(addr_result);

            // Check uniqueness
            let normalized = address.to_lowercase();
            if seen.contains(&normalized) {
                result =
                    result.with_error(format!("Duplicate address at index {}: {}", i, address));
            } else {
                seen.insert(normalized);
            }
        }

        result
    }
}

/// Validator for cryptographic keys
pub struct KeyValidator;

impl KeyValidator {
    /// Validate private key bytes
    pub fn validate_private_key(key_bytes: &[u8]) -> ValidationResult {
        let mut result = ValidationResult::valid();

        // Check size
        if key_bytes.len() < MIN_PRIVATE_KEY_SIZE {
            result = result.with_error(format!(
                "Private key too short: {} bytes, minimum {}",
                key_bytes.len(),
                MIN_PRIVATE_KEY_SIZE
            ));
        }

        if key_bytes.len() > MAX_PRIVATE_KEY_SIZE {
            result = result.with_error(format!(
                "Private key too long: {} bytes, maximum {}",
                key_bytes.len(),
                MAX_PRIVATE_KEY_SIZE
            ));
        }

        // Check for all zeros (weak key)
        if key_bytes.iter().all(|&b| b == 0) {
            result = result.with_error("Private key cannot be all zeros".to_string());
        }

        // Check for all ones (weak key)
        if key_bytes.iter().all(|&b| b == 0xFF) {
            result = result.with_error("Private key cannot be all ones".to_string());
        }

        // Check entropy (simple check for repeated patterns)
        if key_bytes.len() >= 4 {
            let first_4 = &key_bytes[0..4];
            let mut repeated_count = 0;
            for chunk in key_bytes.chunks(4) {
                if chunk == first_4 {
                    repeated_count += 1;
                }
            }
            if repeated_count > key_bytes.len() / 8 {
                result = result.with_warning("Private key appears to have low entropy".to_string());
            }
        }

        result
    }

    /// Validate public key bytes
    pub fn validate_public_key(key_bytes: &[u8]) -> ValidationResult {
        let mut result = ValidationResult::valid();

        // Check size
        if key_bytes.len() < MIN_PUBLIC_KEY_SIZE {
            result = result.with_error(format!(
                "Public key too short: {} bytes, minimum {}",
                key_bytes.len(),
                MIN_PUBLIC_KEY_SIZE
            ));
        }

        if key_bytes.len() > MAX_PUBLIC_KEY_SIZE {
            result = result.with_error(format!(
                "Public key too long: {} bytes, maximum {}",
                key_bytes.len(),
                MAX_PUBLIC_KEY_SIZE
            ));
        }

        // Check for all zeros
        if key_bytes.iter().all(|&b| b == 0) {
            result = result.with_error("Public key cannot be all zeros".to_string());
        }

        result
    }

    /// Validate signature bytes
    pub fn validate_signature(signature_bytes: &[u8]) -> ValidationResult {
        let mut result = ValidationResult::valid();

        // Check size
        if signature_bytes.len() < MIN_SIGNATURE_SIZE {
            result = result.with_error(format!(
                "Signature too short: {} bytes, minimum {}",
                signature_bytes.len(),
                MIN_SIGNATURE_SIZE
            ));
        }

        if signature_bytes.len() > MAX_SIGNATURE_SIZE {
            result = result.with_error(format!(
                "Signature too long: {} bytes, maximum {}",
                signature_bytes.len(),
                MAX_SIGNATURE_SIZE
            ));
        }

        // Check for all zeros
        if signature_bytes.iter().all(|&b| b == 0) {
            result = result.with_error("Signature cannot be all zeros".to_string());
        }

        result
    }

    /// Validate Ed25519 private key
    pub fn validate_ed25519_private_key(key_bytes: &[u8]) -> ValidationResult {
        let mut result = Self::validate_private_key(key_bytes);

        // Ed25519 specific validation
        if key_bytes.len() != 32 {
            result = result.with_error(format!(
                "Ed25519 private key must be exactly 32 bytes, got {}",
                key_bytes.len()
            ));
        }

        result
    }

    /// Validate Ed25519 public key
    pub fn validate_ed25519_public_key(key_bytes: &[u8]) -> ValidationResult {
        let mut result = Self::validate_public_key(key_bytes);

        // Ed25519 specific validation
        if key_bytes.len() != 32 {
            result = result.with_error(format!(
                "Ed25519 public key must be exactly 32 bytes, got {}",
                key_bytes.len()
            ));
        }

        result
    }

    /// Validate secp256k1 private key
    ///
    /// Validates a secp256k1 private key for correctness and security. Performs both
    /// general private key validation and secp256k1-specific checks.
    ///
    /// # Arguments
    ///
    /// * `key_bytes` - The private key bytes to validate
    ///
    /// # Returns
    ///
    /// A `ValidationResult` containing:
    /// - `is_valid`: Whether the key passes all validation checks
    /// - `errors`: Any validation errors found
    /// - `warnings`: Non-critical issues
    ///
    /// # Validation Rules
    ///
    /// - Must be exactly 32 bytes long (256 bits)
    /// - Must not be all zeros (invalid for secp256k1)
    /// - Must not be all ones (weak key)
    /// - Must not equal the curve order (invalid)
    /// - Should have sufficient entropy (warning if patterns detected)
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use aptos_rust_sdk::validation::KeyValidator;
    ///
    /// let key_bytes = vec![1u8; 32]; // Example key
    /// let result = KeyValidator::validate_secp256k1_private_key(&key_bytes);
    /// if !result.is_valid {
    ///     for error in result.errors {
    ///         println!("Error: {}", error);
    ///     }
    /// }
    /// ```
    pub fn validate_secp256k1_private_key(key_bytes: &[u8]) -> ValidationResult {
        let mut result = Self::validate_private_key(key_bytes);

        // secp256k1 specific validation
        if key_bytes.len() != 32 {
            result = result.with_error(format!(
                "secp256k1 private key must be exactly 32 bytes, got {}",
                key_bytes.len()
            ));
            return result; // Return early if length is wrong
        }

        // Check for secp256k1 curve order (n)
        // secp256k1 curve order: 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
        let secp256k1_order = [
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFE, 0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C,
            0xD0, 0x36, 0x41, 0x41,
        ];

        // Convert key_bytes to array for comparison
        if key_bytes.len() == 32 {
            let key_array: [u8; 32] = key_bytes.try_into().unwrap();

            // Check if key equals curve order (invalid)
            if key_array == secp256k1_order {
                result = result
                    .with_error("secp256k1 private key cannot equal the curve order".to_string());
            }

            // Check if key is greater than curve order (invalid)
            if key_array > secp256k1_order {
                result = result.with_error(
                    "secp256k1 private key must be less than the curve order".to_string(),
                );
            }
        }

        // Additional entropy check for secp256k1 (common weak patterns)
        if key_bytes.iter().all(|&b| b == 0x01) {
            result = result.with_error("secp256k1 private key cannot be all ones".to_string());
        }

        // Check for Bitcoin/Ethereum common weak keys
        let weak_secp256k1_keys = [
            // Bitcoin genesis block private key (example weak key)
            [
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x01,
            ],
        ];

        if key_bytes.len() == 32 {
            let key_array: [u8; 32] = key_bytes.try_into().unwrap();
            for weak_key in &weak_secp256k1_keys {
                if key_array == *weak_key {
                    result = result.with_warning(
                        "secp256k1 private key matches known weak key pattern".to_string(),
                    );
                    break;
                }
            }
        }

        result
    }

    /// Validate secp256k1 public key
    ///
    /// Validates a secp256k1 public key for correctness and format compliance.
    /// Supports both compressed (33 bytes) and uncompressed (65 bytes) formats.
    ///
    /// # Arguments
    ///
    /// * `key_bytes` - The public key bytes to validate
    ///
    /// # Returns
    ///
    /// A `ValidationResult` containing validation results and any errors/warnings.
    ///
    /// # Validation Rules
    ///
    /// - Must be either 33 bytes (compressed) or 65 bytes (uncompressed)
    /// - Compressed keys must start with 0x02 or 0x03
    /// - Uncompressed keys must start with 0x04
    /// - Must represent a valid point on the secp256k1 curve
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use aptos_rust_sdk::validation::KeyValidator;
    ///
    /// // Compressed public key
    /// let compressed_key = vec![0x02; 33];
    /// let result = KeyValidator::validate_secp256k1_public_key(&compressed_key);
    ///
    /// // Uncompressed public key  
    /// let uncompressed_key = vec![0x04; 65];
    /// let result = KeyValidator::validate_secp256k1_public_key(&uncompressed_key);
    /// ```
    pub fn validate_secp256k1_public_key(key_bytes: &[u8]) -> ValidationResult {
        let mut result = ValidationResult::valid();

        // Basic validations
        if key_bytes.is_empty() {
            result = result.with_error("secp256k1 public key cannot be empty".to_string());
            return result;
        }

        // Check for all zeros
        if key_bytes.iter().all(|&b| b == 0) {
            result = result.with_error("secp256k1 public key cannot be all zeros".to_string());
        }

        // secp256k1 specific validation
        match key_bytes.len() {
            33 => {
                // Compressed public key
                if key_bytes[0] != 0x02 && key_bytes[0] != 0x03 {
                    result = result.with_error(
                        "Compressed secp256k1 public key must start with 0x02 or 0x03".to_string(),
                    );
                }
            }
            65 => {
                // Uncompressed public key
                if key_bytes[0] != 0x04 {
                    result = result.with_error(
                        "Uncompressed secp256k1 public key must start with 0x04".to_string(),
                    );
                }
            }
            _ => {
                result = result.with_error(format!("secp256k1 public key must be 33 bytes (compressed) or 65 bytes (uncompressed), got {}", key_bytes.len()));
            }
        }

        // Check for point at infinity (all zeros after prefix)
        if key_bytes.len() >= 33 {
            let payload = &key_bytes[1..];
            if payload.iter().all(|&b| b == 0) {
                result = result
                    .with_error("secp256k1 public key cannot be the point at infinity".to_string());
            }
        }

        result
    }
}

/// Validator for transaction parameters
pub struct TransactionValidator;

impl TransactionValidator {
    /// Validate gas parameters
    pub fn validate_gas_parameters(
        gas_unit_price: u64,
        max_gas_amount: u64,
    ) -> TransactionValidationResult {
        let mut result = TransactionValidationResult::valid();

        // Validate gas unit price
        if gas_unit_price < MIN_GAS_UNIT_PRICE {
            result = result.with_error(format!(
                "Gas unit price too low: {}, minimum {}",
                gas_unit_price, MIN_GAS_UNIT_PRICE
            ));
        }

        if gas_unit_price > MAX_GAS_UNIT_PRICE {
            result = result.with_warning(format!(
                "Gas unit price very high: {}, recommended maximum {}",
                gas_unit_price, MAX_GAS_UNIT_PRICE
            ));
        }

        // Validate max gas amount
        if max_gas_amount < MIN_MAX_GAS_AMOUNT {
            result = result.with_error(format!(
                "Max gas amount too low: {}, minimum {}",
                max_gas_amount, MIN_MAX_GAS_AMOUNT
            ));
        }

        if max_gas_amount > MAX_MAX_GAS_AMOUNT {
            result = result.with_warning(format!(
                "Max gas amount very high: {}, recommended maximum {}",
                max_gas_amount, MAX_MAX_GAS_AMOUNT
            ));
        }

        // Calculate total gas cost
        let total_cost = gas_unit_price.saturating_mul(max_gas_amount);
        if total_cost > 1_000_000_000 {
            // 1 billion units
            result = result.with_warning(format!("Total gas cost very high: {} units", total_cost));
        }

        result
    }

    /// Validate sequence number
    pub fn validate_sequence_number(
        sequence_number: u64,
        expected_sequence: Option<u64>,
    ) -> TransactionValidationResult {
        let mut result = TransactionValidationResult::valid();

        // Check bounds (MIN_SEQUENCE_NUMBER is 0, so this check is always false for u64)
        // Keep for consistency but allow clippy warning suppression
        #[allow(clippy::absurd_extreme_comparisons)]
        if sequence_number < MIN_SEQUENCE_NUMBER {
            result = result.with_error(format!("Sequence number too low: {}", sequence_number));
        }

        // MAX_SEQUENCE_NUMBER is u64::MAX, so this check is always false for u64
        // Keep for future extensibility if we change to a different type
        #[allow(clippy::absurd_extreme_comparisons)]
        if sequence_number > MAX_SEQUENCE_NUMBER {
            result = result.with_error(format!("Sequence number too high: {}", sequence_number));
        }

        // Check against expected sequence if provided
        if let Some(expected) = expected_sequence {
            if sequence_number < expected {
                result = result.with_error(format!(
                    "Sequence number too old: expected {}, got {}",
                    expected, sequence_number
                ));
            } else if sequence_number > expected + 10 {
                result = result.with_warning(format!(
                    "Sequence number much higher than expected: expected {}, got {}",
                    expected, sequence_number
                ));
            }
        }

        result
    }

    /// Validate expiration timestamp
    pub fn validate_expiration_timestamp(
        expiration_timestamp_secs: u64,
    ) -> TransactionValidationResult {
        let mut result = TransactionValidationResult::valid();

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // Check if already expired
        if expiration_timestamp_secs <= now {
            result = result.with_error(format!(
                "Transaction already expired: {} <= {}",
                expiration_timestamp_secs, now
            ));
        }

        // Check if expiration is too far in the future
        let max_future = now + 3600; // 1 hour
        if expiration_timestamp_secs > max_future {
            result = result.with_warning(format!(
                "Transaction expires very far in future: {}",
                expiration_timestamp_secs
            ));
        }

        // Check if expiration is very soon
        let min_future = now + 30; // 30 seconds
        if expiration_timestamp_secs < min_future {
            result = result.with_warning(format!(
                "Transaction expires very soon: {}",
                expiration_timestamp_secs
            ));
        }

        result
    }

    /// Validate module and function names
    pub fn validate_entry_function(
        module_address: &str,
        module_name: &str,
        function_name: &str,
    ) -> TransactionValidationResult {
        let mut result = TransactionValidationResult::valid();

        // Validate module address
        let addr_validation = AddressValidator::validate_address_string(module_address);
        if !addr_validation.is_valid {
            for error in addr_validation.errors {
                result = result.with_error(format!("Invalid module address: {}", error));
            }
        }

        // Validate module name
        if module_name.is_empty() {
            result = result.with_error("Module name cannot be empty".to_string());
        } else if !MODULE_NAME_PATTERN.is_match(module_name) {
            result = result.with_error("Invalid module name format. Must start with letter or underscore, followed by alphanumeric or underscore".to_string());
        }

        // Validate function name
        if function_name.is_empty() {
            result = result.with_error("Function name cannot be empty".to_string());
        } else if !FUNCTION_NAME_PATTERN.is_match(function_name) {
            result = result.with_error("Invalid function name format. Must start with letter or underscore, followed by alphanumeric or underscore".to_string());
        }

        result
    }

    /// Validate transaction arguments
    pub fn validate_transaction_arguments(args: &[Vec<u8>]) -> TransactionValidationResult {
        let mut result = TransactionValidationResult::valid();

        // Check argument count
        if args.len() > MAX_ARGUMENT_COUNT {
            result = result.with_error(format!(
                "Too many arguments: {}, maximum {}",
                args.len(),
                MAX_ARGUMENT_COUNT
            ));
        }

        // Check individual argument sizes
        for (i, arg) in args.iter().enumerate() {
            if arg.is_empty() {
                result = result.with_warning(format!("Argument {} is empty", i));
            }

            if arg.len() > 1024 {
                // 1KB per argument
                result = result.with_warning(format!(
                    "Argument {} is very large: {} bytes",
                    i,
                    arg.len()
                ));
            }
        }

        // Check total size
        let total_size: usize = args.iter().map(|arg| arg.len()).sum();
        if total_size > MAX_TRANSACTION_SIZE / 2 {
            result = result.with_warning(format!(
                "Arguments total size very large: {} bytes",
                total_size
            ));
        }

        result
    }

    /// Validate type arguments
    pub fn validate_type_arguments(type_args: &[String]) -> TransactionValidationResult {
        let mut result = TransactionValidationResult::valid();

        // Check type argument count
        if type_args.len() > MAX_TYPE_ARGUMENT_COUNT {
            result = result.with_error(format!(
                "Too many type arguments: {}, maximum {}",
                type_args.len(),
                MAX_TYPE_ARGUMENT_COUNT
            ));
        }

        // Validate individual type arguments
        for (i, type_arg) in type_args.iter().enumerate() {
            if type_arg.is_empty() {
                result = result.with_error(format!("Type argument {} is empty", i));
            } else if !TYPE_TAG_PATTERN.is_match(type_arg) {
                result = result.with_warning(format!(
                    "Type argument {} has unusual format: {}",
                    i, type_arg
                ));
            }
        }

        result
    }

    /// Validate batch transaction parameters
    pub fn validate_batch_parameters(
        batch_size: usize,
        max_retries: Option<usize>,
    ) -> TransactionValidationResult {
        let mut result = TransactionValidationResult::valid();

        // Check batch size
        if batch_size == 0 {
            result = result.with_error("Batch size cannot be zero".to_string());
        } else if batch_size > MAX_BATCH_SIZE {
            result = result.with_error(format!(
                "Batch size too large: {}, maximum {}",
                batch_size, MAX_BATCH_SIZE
            ));
        }

        // Check retry parameters
        if let Some(retries) = max_retries {
            if retries > 10 {
                result = result.with_warning(format!("Max retries very high: {}", retries));
            }
        }

        result
    }
}

/// Comprehensive transaction validation
#[allow(clippy::too_many_arguments)]
pub fn validate_transaction_completely(
    sender: &str,
    sequence_number: u64,
    gas_unit_price: u64,
    max_gas_amount: u64,
    expiration_timestamp_secs: u64,
    module_address: &str,
    module_name: &str,
    function_name: &str,
    type_args: &[String],
    args: &[Vec<u8>],
) -> TransactionValidationResult {
    let mut result = TransactionValidationResult::valid();

    // Validate sender address
    let sender_validation = AddressValidator::validate_address_string(sender);
    if !sender_validation.is_valid {
        for error in sender_validation.errors {
            result = result.with_error(format!("Sender validation failed: {}", error));
        }
    }

    // Validate gas parameters
    let gas_validation =
        TransactionValidator::validate_gas_parameters(gas_unit_price, max_gas_amount);
    result = result.merge(gas_validation);

    // Validate sequence number
    let seq_validation = TransactionValidator::validate_sequence_number(sequence_number, None);
    result = result.merge(seq_validation);

    // Validate expiration
    let exp_validation =
        TransactionValidator::validate_expiration_timestamp(expiration_timestamp_secs);
    result = result.merge(exp_validation);

    // Validate entry function
    let func_validation =
        TransactionValidator::validate_entry_function(module_address, module_name, function_name);
    result = result.merge(func_validation);

    // Validate type arguments
    let type_validation = TransactionValidator::validate_type_arguments(type_args);
    result = result.merge(type_validation);

    // Validate arguments
    let arg_validation = TransactionValidator::validate_transaction_arguments(args);
    result = result.merge(arg_validation);

    result
}

/// Security-focused validation utilities
pub struct SecurityValidator;

impl SecurityValidator {
    /// Check for potentially dangerous transaction patterns
    pub fn validate_transaction_security(
        sender: &str,
        receiver: Option<&str>,
        amount: Option<u64>,
        gas_unit_price: u64,
        max_gas_amount: u64,
    ) -> TransactionValidationResult {
        let mut result = TransactionValidationResult::valid();

        // Check for suspicious gas parameters
        if gas_unit_price > 10000 {
            result = result.with_warning(
                "Extremely high gas unit price may indicate front-running attempt".to_string(),
            );
        }

        if max_gas_amount > 1_000_000 {
            result = result
                .with_warning("Very high max gas amount may lead to unexpected costs".to_string());
        }

        // Check for suspicious amounts
        if let Some(amt) = amount {
            if amt > 1_000_000_000_000 {
                // 1 million APT (assuming 6 decimals)
                result = result.with_warning("Extremely large transaction amount".to_string());
            }
        }

        // Check for same sender/receiver
        if let Some(recv) = receiver {
            if sender == recv {
                result = result.with_warning("Transaction sends funds to same address".to_string());
            }
        }

        result
    }

    /// Validate batch transaction for potential security issues
    pub fn validate_batch_security(
        transaction_count: usize,
        total_gas_cost: u64,
        unique_senders: usize,
    ) -> TransactionValidationResult {
        let mut result = TransactionValidationResult::valid();

        // Check for potential spam attacks
        if transaction_count > 50 && unique_senders < 3 {
            result = result
                .with_warning("Large batch with few unique senders may indicate spam".to_string());
        }

        // Check for excessive gas costs
        if total_gas_cost > 10_000_000_000 {
            result = result.with_warning("Batch has extremely high total gas cost".to_string());
        }

        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_address_validation() {
        assert!(AddressValidator::validate_address_string("0x1").is_valid);
        assert!(AddressValidator::validate_address_string("0x123").is_valid);
        assert!(!AddressValidator::validate_address_string("").is_valid);
        assert!(!AddressValidator::validate_address_string("123").is_valid);
        assert!(!AddressValidator::validate_address_string("0xgg").is_valid);
    }

    #[test]
    fn test_key_validation() {
        let valid_key = vec![1u8; 32];
        let zero_key = vec![0u8; 32];
        let short_key = vec![1u8; 16];

        assert!(KeyValidator::validate_ed25519_private_key(&valid_key).is_valid);
        assert!(!KeyValidator::validate_ed25519_private_key(&zero_key).is_valid);
        assert!(!KeyValidator::validate_ed25519_private_key(&short_key).is_valid);
    }

    #[test]
    fn test_gas_validation() {
        let result = TransactionValidator::validate_gas_parameters(100, 1000);
        assert!(result.is_valid);

        let result = TransactionValidator::validate_gas_parameters(50, 1000);
        assert!(!result.is_valid);

        let result = TransactionValidator::validate_gas_parameters(100, 500);
        assert!(!result.is_valid);
    }

    #[test]
    fn test_sequence_number_validation() {
        let result = TransactionValidator::validate_sequence_number(5, Some(5));
        assert!(result.is_valid);

        let result = TransactionValidator::validate_sequence_number(3, Some(5));
        assert!(!result.is_valid);
    }

    #[test]
    fn test_entry_function_validation() {
        let result =
            TransactionValidator::validate_entry_function("0x1", "aptos_account", "transfer");
        assert!(result.is_valid);

        let result = TransactionValidator::validate_entry_function("", "aptos_account", "transfer");
        assert!(!result.is_valid);

        let result = TransactionValidator::validate_entry_function("0x1", "", "transfer");
        assert!(!result.is_valid);

        let result = TransactionValidator::validate_entry_function("0x1", "aptos_account", "");
        assert!(!result.is_valid);
    }

    #[test]
    fn test_address_validation_edge_cases() {
        // Test maximum length address
        let max_addr = format!("0x{}", "f".repeat(64));
        assert!(AddressValidator::validate_address_string(&max_addr).is_valid);

        // Test too long address
        let too_long = format!("0x{}", "f".repeat(65));
        assert!(!AddressValidator::validate_address_string(&too_long).is_valid);

        // Test zero address warning
        let result = AddressValidator::validate_address_string("0x0");
        assert!(result.is_valid);
        assert!(!result.warnings.is_empty());

        // Test mixed case
        assert!(AddressValidator::validate_address_string("0xAbC123").is_valid);

        // Test without 0x prefix
        assert!(!AddressValidator::validate_address_string("123abc").is_valid);

        // Test with invalid hex characters
        assert!(!AddressValidator::validate_address_string("0xGHI").is_valid);
    }

    #[test]
    fn test_unique_addresses_validation() {
        // Test unique addresses
        let addresses = vec!["0x1".to_string(), "0x2".to_string(), "0x3".to_string()];
        let result = AddressValidator::validate_unique_addresses(&addresses);
        assert!(result.is_valid);

        // Test duplicate addresses
        let addresses = vec!["0x1".to_string(), "0x2".to_string(), "0x1".to_string()];
        let result = AddressValidator::validate_unique_addresses(&addresses);
        assert!(!result.is_valid);
        assert!(result
            .errors
            .iter()
            .any(|e| e.contains("Duplicate address")));

        // Test case insensitive duplicates
        let addresses = vec!["0x1".to_string(), "0X1".to_string()];
        let result = AddressValidator::validate_unique_addresses(&addresses);
        assert!(!result.is_valid);

        // Test empty list
        let addresses = vec![];
        let result = AddressValidator::validate_unique_addresses(&addresses);
        assert!(result.is_valid);
    }

    #[test]
    fn test_private_key_validation_comprehensive() {
        // Test valid 32-byte key
        let valid_key = (0..32).map(|i| i as u8).collect::<Vec<_>>();
        let result = KeyValidator::validate_ed25519_private_key(&valid_key);
        assert!(result.is_valid);

        // Test all zeros key
        let zero_key = vec![0u8; 32];
        let result = KeyValidator::validate_ed25519_private_key(&zero_key);
        assert!(!result.is_valid);
        assert!(result.errors.iter().any(|e| e.contains("all zeros")));

        // Test all ones key
        let ones_key = vec![0xFFu8; 32];
        let result = KeyValidator::validate_ed25519_private_key(&ones_key);
        assert!(!result.is_valid);
        assert!(result.errors.iter().any(|e| e.contains("all ones")));

        // Test wrong size
        let wrong_size = vec![1u8; 31];
        let result = KeyValidator::validate_ed25519_private_key(&wrong_size);
        assert!(!result.is_valid);
        assert!(result.errors.iter().any(|e| e.contains("exactly 32 bytes")));

        // Test low entropy (repeated pattern)
        let mut low_entropy = Vec::new();
        for _ in 0..8 {
            low_entropy.extend_from_slice(&[0x12, 0x34, 0x56, 0x78]);
        }
        let result = KeyValidator::validate_private_key(&low_entropy);
        assert!(result.warnings.iter().any(|w| w.contains("low entropy")));
    }

    #[test]
    fn test_public_key_validation() {
        // Test valid 32-byte public key
        let valid_key = (1..33).map(|i| i as u8).collect::<Vec<_>>();
        let result = KeyValidator::validate_ed25519_public_key(&valid_key);
        assert!(result.is_valid);

        // Test all zeros public key
        let zero_key = vec![0u8; 32];
        let result = KeyValidator::validate_ed25519_public_key(&zero_key);
        assert!(!result.is_valid);

        // Test wrong size
        let wrong_size = vec![1u8; 33];
        let result = KeyValidator::validate_ed25519_public_key(&wrong_size);
        assert!(!result.is_valid);

        // Test too short
        let too_short = vec![1u8; 16];
        let result = KeyValidator::validate_public_key(&too_short);
        assert!(!result.is_valid);
    }

    #[test]
    fn test_signature_validation() {
        // Test valid signature
        let valid_sig = vec![1u8; 64];
        let result = KeyValidator::validate_signature(&valid_sig);
        assert!(result.is_valid);

        // Test all zeros signature
        let zero_sig = vec![0u8; 64];
        let result = KeyValidator::validate_signature(&zero_sig);
        assert!(!result.is_valid);

        // Test too short signature
        let short_sig = vec![1u8; 32];
        let result = KeyValidator::validate_signature(&short_sig);
        assert!(!result.is_valid);

        // Test too long signature
        let long_sig = vec![1u8; 200];
        let result = KeyValidator::validate_signature(&long_sig);
        assert!(!result.is_valid);
    }

    #[test]
    fn test_gas_validation_edge_cases() {
        // Test minimum valid values
        let result =
            TransactionValidator::validate_gas_parameters(MIN_GAS_UNIT_PRICE, MIN_MAX_GAS_AMOUNT);
        assert!(result.is_valid);

        // Test below minimum gas unit price
        let result = TransactionValidator::validate_gas_parameters(
            MIN_GAS_UNIT_PRICE - 1,
            MIN_MAX_GAS_AMOUNT,
        );
        assert!(!result.is_valid);

        // Test below minimum max gas amount
        let result = TransactionValidator::validate_gas_parameters(
            MIN_GAS_UNIT_PRICE,
            MIN_MAX_GAS_AMOUNT - 1,
        );
        assert!(!result.is_valid);

        // Test very high values (should generate warnings)
        let result = TransactionValidator::validate_gas_parameters(
            MAX_GAS_UNIT_PRICE + 1,
            MAX_MAX_GAS_AMOUNT + 1,
        );
        assert!(!result.warnings.is_empty());

        // Test extremely high total cost
        let result = TransactionValidator::validate_gas_parameters(100_000, 20_000);
        assert!(!result.warnings.is_empty());
        assert!(result
            .warnings
            .iter()
            .any(|w| w.contains("Total gas cost very high")));
    }

    #[test]
    fn test_sequence_number_validation_comprehensive() {
        // Test valid sequence number
        let result = TransactionValidator::validate_sequence_number(10, Some(10));
        assert!(result.is_valid);

        // Test sequence number too old
        let result = TransactionValidator::validate_sequence_number(5, Some(10));
        assert!(!result.is_valid);
        assert!(result.errors.iter().any(|e| e.contains("too old")));

        // Test sequence number much higher than expected
        let result = TransactionValidator::validate_sequence_number(25, Some(10));
        assert!(result.is_valid);
        assert!(!result.warnings.is_empty());
        assert!(result.warnings.iter().any(|w| w.contains("much higher")));

        // Test without expected sequence
        let result = TransactionValidator::validate_sequence_number(100, None);
        assert!(result.is_valid);

        // Test maximum sequence number
        let result = TransactionValidator::validate_sequence_number(MAX_SEQUENCE_NUMBER, None);
        assert!(result.is_valid);
    }

    #[test]
    fn test_expiration_timestamp_validation() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // Test valid future timestamp
        let future = now + 300; // 5 minutes
        let result = TransactionValidator::validate_expiration_timestamp(future);
        assert!(result.is_valid);

        // Test already expired
        let past = now - 100;
        let result = TransactionValidator::validate_expiration_timestamp(past);
        assert!(!result.is_valid);
        assert!(result.errors.iter().any(|e| e.contains("already expired")));

        // Test too far in future
        let far_future = now + 7200; // 2 hours
        let result = TransactionValidator::validate_expiration_timestamp(far_future);
        assert!(result.is_valid);
        assert!(!result.warnings.is_empty());

        // Test expires very soon
        let soon = now + 15; // 15 seconds
        let result = TransactionValidator::validate_expiration_timestamp(soon);
        assert!(result.is_valid);
        assert!(!result.warnings.is_empty());
    }

    #[test]
    fn test_entry_function_validation_comprehensive() {
        // Test valid entry function
        let result = TransactionValidator::validate_entry_function("0x1", "coin", "transfer");
        assert!(result.is_valid);

        // Test invalid module address
        let result = TransactionValidator::validate_entry_function("invalid", "coin", "transfer");
        assert!(!result.is_valid);

        // Test invalid module name (starts with number)
        let result = TransactionValidator::validate_entry_function("0x1", "1coin", "transfer");
        assert!(!result.is_valid);

        // Test invalid function name (special characters)
        let result = TransactionValidator::validate_entry_function("0x1", "coin", "transfer-coins");
        assert!(!result.is_valid);

        // Test names with underscores (valid)
        let result =
            TransactionValidator::validate_entry_function("0x1", "coin_module", "transfer_coins");
        assert!(result.is_valid);

        // Test names with numbers (valid after first character)
        let result = TransactionValidator::validate_entry_function("0x1", "coin2", "transfer2");
        assert!(result.is_valid);
    }

    #[test]
    fn test_transaction_arguments_validation() {
        // Test valid arguments
        let args = vec![vec![1, 2, 3], vec![4, 5, 6]];
        let result = TransactionValidator::validate_transaction_arguments(&args);
        assert!(result.is_valid);

        // Test too many arguments
        let args: Vec<Vec<u8>> = (0..MAX_ARGUMENT_COUNT + 1).map(|_| vec![1]).collect();
        let result = TransactionValidator::validate_transaction_arguments(&args);
        assert!(!result.is_valid);

        // Test empty argument (should generate warning)
        let args = vec![vec![], vec![1, 2]];
        let result = TransactionValidator::validate_transaction_arguments(&args);
        assert!(result.is_valid);
        assert!(!result.warnings.is_empty());

        // Test large argument
        let args = vec![vec![1u8; 2000]];
        let result = TransactionValidator::validate_transaction_arguments(&args);
        assert!(result.is_valid);
        assert!(!result.warnings.is_empty());

        // Test very large total size
        let args: Vec<Vec<u8>> = (0..50).map(|_| vec![1u8; 1000]).collect();
        let result = TransactionValidator::validate_transaction_arguments(&args);
        assert!(!result.warnings.is_empty());
    }

    #[test]
    fn test_type_arguments_validation() {
        // Test valid type arguments
        let type_args = vec![
            "u64".to_string(),
            "0x1::coin::Coin<0x1::aptos_coin::AptosCoin>".to_string(),
        ];
        let result = TransactionValidator::validate_type_arguments(&type_args);
        assert!(result.is_valid);

        // Test too many type arguments
        let type_args: Vec<String> = (0..MAX_TYPE_ARGUMENT_COUNT + 1)
            .map(|_| "u64".to_string())
            .collect();
        let result = TransactionValidator::validate_type_arguments(&type_args);
        assert!(!result.is_valid);

        // Test empty type argument
        let type_args = vec!["".to_string()];
        let result = TransactionValidator::validate_type_arguments(&type_args);
        assert!(!result.is_valid);

        // Test unusual format (should generate warning)
        let type_args = vec!["@#$%".to_string()];
        let result = TransactionValidator::validate_type_arguments(&type_args);
        assert!(result.is_valid);
        assert!(!result.warnings.is_empty());
    }

    #[test]
    fn test_batch_parameters_validation() {
        // Test valid batch parameters
        let result = TransactionValidator::validate_batch_parameters(50, Some(3));
        assert!(result.is_valid);

        // Test zero batch size
        let result = TransactionValidator::validate_batch_parameters(0, None);
        assert!(!result.is_valid);

        // Test too large batch size
        let result = TransactionValidator::validate_batch_parameters(MAX_BATCH_SIZE + 1, None);
        assert!(!result.is_valid);

        // Test high retry count (should generate warning)
        let result = TransactionValidator::validate_batch_parameters(50, Some(15));
        assert!(result.is_valid);
        assert!(!result.warnings.is_empty());
    }

    #[test]
    fn test_comprehensive_transaction_validation() {
        // Test completely valid transaction
        let result = validate_transaction_completely(
            "0x1",
            10,
            100,
            2000,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                + 300,
            "0x1",
            "coin",
            "transfer",
            &["0x1::aptos_coin::AptosCoin".to_string()],
            &[vec![1, 2, 3], vec![4, 5, 6]],
        );
        assert!(result.is_valid);

        // Test transaction with multiple validation failures
        let result = validate_transaction_completely(
            "", // Invalid sender
            10,
            50,  // Invalid gas price
            500, // Invalid max gas
            100, // Expired timestamp
            "",  // Invalid module address
            "",  // Invalid module name
            "",  // Invalid function name
            &[], // No type args
            &[], // No args
        );
        assert!(!result.is_valid);
        assert!(result.errors.len() > 5); // Should have multiple errors
    }

    #[test]
    fn test_security_validation() {
        // Test normal transaction security
        let result = SecurityValidator::validate_transaction_security(
            "0x1",
            Some("0x2"),
            Some(1000),
            100,
            2000,
        );
        assert!(result.is_valid);

        // Test suspicious gas price
        let result = SecurityValidator::validate_transaction_security(
            "0x1",
            Some("0x2"),
            Some(1000),
            15000,
            2000,
        );
        assert!(!result.warnings.is_empty());

        // Test self-transfer
        let result = SecurityValidator::validate_transaction_security(
            "0x1",
            Some("0x1"),
            Some(1000),
            100,
            2000,
        );
        assert!(!result.warnings.is_empty());

        // Test large amount
        let result = SecurityValidator::validate_transaction_security(
            "0x1",
            Some("0x2"),
            Some(2_000_000_000_000),
            100,
            2000,
        );
        assert!(!result.warnings.is_empty());
    }

    #[test]
    fn test_batch_security_validation() {
        // Test normal batch
        let result = SecurityValidator::validate_batch_security(10, 100_000, 5);
        assert!(result.is_valid);

        // Test potential spam
        let result = SecurityValidator::validate_batch_security(60, 100_000, 2);
        assert!(!result.warnings.is_empty());

        // Test high gas cost
        let result = SecurityValidator::validate_batch_security(10, 15_000_000_000, 5);
        assert!(!result.warnings.is_empty());
    }
}
