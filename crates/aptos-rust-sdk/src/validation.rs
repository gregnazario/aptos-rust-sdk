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

use std::collections::HashSet;
use regex::Regex;
use once_cell::sync::Lazy;

use aptos_rust_sdk_types::api_types::address::AccountAddress;
use crate::account::{AccountError, ValidationResult};
use crate::transaction::{TransactionError, TransactionValidationResult};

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
static ADDRESS_PATTERN: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^0x[a-fA-F0-9]{1,64}$").expect("Invalid address regex")
});

static MODULE_NAME_PATTERN: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^[a-zA-Z_][a-zA-Z0-9_]*$").expect("Invalid module name regex")
});

static FUNCTION_NAME_PATTERN: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^[a-zA-Z_][a-zA-Z0-9_]*$").expect("Invalid function name regex")
});

static TYPE_TAG_PATTERN: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^[a-zA-Z0-9_::<>,\s]+$").expect("Invalid type tag regex")
});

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
            result = result.with_error("Invalid address format. Expected 0x followed by 1-64 hex characters".to_string());
        }
        
        // Check length (after 0x prefix)
        if address.len() > 66 { // 0x + 64 hex chars
            result = result.with_error("Address too long. Maximum 64 hex characters after 0x prefix".to_string());
        }
        
        // Check for special addresses
        if address == "0x0" {
            result = result.with_warning("Using zero address, which may have special meaning".to_string());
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
                result = result.with_error(format!("Duplicate address at index {}: {}", i, address));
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
            result = result.with_error(format!("Private key too short: {} bytes, minimum {}", 
                key_bytes.len(), MIN_PRIVATE_KEY_SIZE));
        }
        
        if key_bytes.len() > MAX_PRIVATE_KEY_SIZE {
            result = result.with_error(format!("Private key too long: {} bytes, maximum {}", 
                key_bytes.len(), MAX_PRIVATE_KEY_SIZE));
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
            result = result.with_error(format!("Public key too short: {} bytes, minimum {}", 
                key_bytes.len(), MIN_PUBLIC_KEY_SIZE));
        }
        
        if key_bytes.len() > MAX_PUBLIC_KEY_SIZE {
            result = result.with_error(format!("Public key too long: {} bytes, maximum {}", 
                key_bytes.len(), MAX_PUBLIC_KEY_SIZE));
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
            result = result.with_error(format!("Signature too short: {} bytes, minimum {}", 
                signature_bytes.len(), MIN_SIGNATURE_SIZE));
        }
        
        if signature_bytes.len() > MAX_SIGNATURE_SIZE {
            result = result.with_error(format!("Signature too long: {} bytes, maximum {}", 
                signature_bytes.len(), MAX_SIGNATURE_SIZE));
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
            result = result.with_error(format!("Ed25519 private key must be exactly 32 bytes, got {}", key_bytes.len()));
        }
        
        result
    }
    
    /// Validate Ed25519 public key
    pub fn validate_ed25519_public_key(key_bytes: &[u8]) -> ValidationResult {
        let mut result = Self::validate_public_key(key_bytes);
        
        // Ed25519 specific validation
        if key_bytes.len() != 32 {
            result = result.with_error(format!("Ed25519 public key must be exactly 32 bytes, got {}", key_bytes.len()));
        }
        
        result
    }
}

/// Validator for transaction parameters
pub struct TransactionValidator;

impl TransactionValidator {
    /// Validate gas parameters
    pub fn validate_gas_parameters(gas_unit_price: u64, max_gas_amount: u64) -> TransactionValidationResult {
        let mut result = TransactionValidationResult::valid();
        
        // Validate gas unit price
        if gas_unit_price < MIN_GAS_UNIT_PRICE {
            result = result.with_error(format!("Gas unit price too low: {}, minimum {}", 
                gas_unit_price, MIN_GAS_UNIT_PRICE));
        }
        
        if gas_unit_price > MAX_GAS_UNIT_PRICE {
            result = result.with_warning(format!("Gas unit price very high: {}, recommended maximum {}", 
                gas_unit_price, MAX_GAS_UNIT_PRICE));
        }
        
        // Validate max gas amount
        if max_gas_amount < MIN_MAX_GAS_AMOUNT {
            result = result.with_error(format!("Max gas amount too low: {}, minimum {}", 
                max_gas_amount, MIN_MAX_GAS_AMOUNT));
        }
        
        if max_gas_amount > MAX_MAX_GAS_AMOUNT {
            result = result.with_warning(format!("Max gas amount very high: {}, recommended maximum {}", 
                max_gas_amount, MAX_MAX_GAS_AMOUNT));
        }
        
        // Calculate total gas cost
        let total_cost = gas_unit_price.saturating_mul(max_gas_amount);
        if total_cost > 1_000_000_000 { // 1 billion units
            result = result.with_warning(format!("Total gas cost very high: {} units", total_cost));
        }
        
        result
    }
    
    /// Validate sequence number
    pub fn validate_sequence_number(sequence_number: u64, expected_sequence: Option<u64>) -> TransactionValidationResult {
        let mut result = TransactionValidationResult::valid();
        
        // Check bounds
        if sequence_number < MIN_SEQUENCE_NUMBER {
            result = result.with_error(format!("Sequence number too low: {}", sequence_number));
        }
        
        if sequence_number > MAX_SEQUENCE_NUMBER {
            result = result.with_error(format!("Sequence number too high: {}", sequence_number));
        }
        
        // Check against expected sequence if provided
        if let Some(expected) = expected_sequence {
            if sequence_number < expected {
                result = result.with_error(format!("Sequence number too old: expected {}, got {}", 
                    expected, sequence_number));
            } else if sequence_number > expected + 10 {
                result = result.with_warning(format!("Sequence number much higher than expected: expected {}, got {}", 
                    expected, sequence_number));
            }
        }
        
        result
    }
    
    /// Validate expiration timestamp
    pub fn validate_expiration_timestamp(expiration_timestamp_secs: u64) -> TransactionValidationResult {
        let mut result = TransactionValidationResult::valid();
        
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        
        // Check if already expired
        if expiration_timestamp_secs <= now {
            result = result.with_error(format!("Transaction already expired: {} <= {}", 
                expiration_timestamp_secs, now));
        }
        
        // Check if expiration is too far in the future
        let max_future = now + 3600; // 1 hour
        if expiration_timestamp_secs > max_future {
            result = result.with_warning(format!("Transaction expires very far in future: {}", 
                expiration_timestamp_secs));
        }
        
        // Check if expiration is very soon
        let min_future = now + 30; // 30 seconds
        if expiration_timestamp_secs < min_future {
            result = result.with_warning(format!("Transaction expires very soon: {}", 
                expiration_timestamp_secs));
        }
        
        result
    }
    
    /// Validate module and function names
    pub fn validate_entry_function(module_address: &str, module_name: &str, function_name: &str) -> TransactionValidationResult {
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
            result = result.with_error(format!("Too many arguments: {}, maximum {}", 
                args.len(), MAX_ARGUMENT_COUNT));
        }
        
        // Check individual argument sizes
        for (i, arg) in args.iter().enumerate() {
            if arg.is_empty() {
                result = result.with_warning(format!("Argument {} is empty", i));
            }
            
            if arg.len() > 1024 { // 1KB per argument
                result = result.with_warning(format!("Argument {} is very large: {} bytes", i, arg.len()));
            }
        }
        
        // Check total size
        let total_size: usize = args.iter().map(|arg| arg.len()).sum();
        if total_size > MAX_TRANSACTION_SIZE / 2 {
            result = result.with_warning(format!("Arguments total size very large: {} bytes", total_size));
        }
        
        result
    }
    
    /// Validate type arguments
    pub fn validate_type_arguments(type_args: &[String]) -> TransactionValidationResult {
        let mut result = TransactionValidationResult::valid();
        
        // Check type argument count
        if type_args.len() > MAX_TYPE_ARGUMENT_COUNT {
            result = result.with_error(format!("Too many type arguments: {}, maximum {}", 
                type_args.len(), MAX_TYPE_ARGUMENT_COUNT));
        }
        
        // Validate individual type arguments
        for (i, type_arg) in type_args.iter().enumerate() {
            if type_arg.is_empty() {
                result = result.with_error(format!("Type argument {} is empty", i));
            } else if !TYPE_TAG_PATTERN.is_match(type_arg) {
                result = result.with_warning(format!("Type argument {} has unusual format: {}", i, type_arg));
            }
        }
        
        result
    }
    
    /// Validate batch transaction parameters
    pub fn validate_batch_parameters(batch_size: usize, max_retries: Option<usize>) -> TransactionValidationResult {
        let mut result = TransactionValidationResult::valid();
        
        // Check batch size
        if batch_size == 0 {
            result = result.with_error("Batch size cannot be zero".to_string());
        } else if batch_size > MAX_BATCH_SIZE {
            result = result.with_error(format!("Batch size too large: {}, maximum {}", 
                batch_size, MAX_BATCH_SIZE));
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
    let gas_validation = TransactionValidator::validate_gas_parameters(gas_unit_price, max_gas_amount);
    result = result.merge(gas_validation);
    
    // Validate sequence number
    let seq_validation = TransactionValidator::validate_sequence_number(sequence_number, None);
    result = result.merge(seq_validation);
    
    // Validate expiration
    let exp_validation = TransactionValidator::validate_expiration_timestamp(expiration_timestamp_secs);
    result = result.merge(exp_validation);
    
    // Validate entry function
    let func_validation = TransactionValidator::validate_entry_function(module_address, module_name, function_name);
    result = result.merge(func_validation);
    
    // Validate type arguments
    let type_validation = TransactionValidator::validate_type_arguments(type_args);
    result = result.merge(type_validation);
    
    // Validate arguments
    let arg_validation = TransactionValidator::validate_transaction_arguments(args);
    result = result.merge(arg_validation);
    
    result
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
        let result = TransactionValidator::validate_entry_function("0x1", "aptos_account", "transfer");
        assert!(result.is_valid);
        
        let result = TransactionValidator::validate_entry_function("", "aptos_account", "transfer");
        assert!(!result.is_valid);
        
        let result = TransactionValidator::validate_entry_function("0x1", "", "transfer");
        assert!(!result.is_valid);
        
        let result = TransactionValidator::validate_entry_function("0x1", "aptos_account", "");
        assert!(!result.is_valid);
    }
}