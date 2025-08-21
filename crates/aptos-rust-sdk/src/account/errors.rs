//! Comprehensive error types for account operations
//! 
//! This module provides domain-specific error types for account management,
//! key operations, and authentication workflows with detailed context.

use thiserror::Error;
use aptos_rust_sdk_types::api_types::address::AccountAddress;

/// Comprehensive error type for all account-related operations
#[derive(Error, Debug, Clone)]
pub enum AccountError {
    /// Errors related to private key operations
    #[error("Private key error: {0}")]
    PrivateKey(#[from] PrivateKeyError),
    
    /// Errors related to public key operations
    #[error("Public key error: {0}")]
    PublicKey(#[from] PublicKeyError),
    
    /// Errors related to signature operations
    #[error("Signature error: {0}")]
    Signature(#[from] SignatureError),
    
    /// Errors related to account creation and management
    #[error("Account management error: {0}")]
    Management(#[from] AccountManagementError),
    
    /// Errors related to authentication operations
    #[error("Authentication error: {0}")]
    Authentication(#[from] AuthenticationError),
    
    /// Errors related to multi-key operations
    #[error("Multi-key error: {0}")]
    MultiKey(#[from] MultiKeyError),
    
    /// Generic validation errors with context
    #[error("Validation error: {message}")]
    Validation { message: String },
    
    /// Configuration errors
    #[error("Configuration error: {message}")]
    Configuration { message: String },
}

/// Errors specific to private key operations
#[derive(Error, Debug, Clone)]
pub enum PrivateKeyError {
    #[error("Invalid private key format: {reason}")]
    InvalidFormat { reason: String },
    
    #[error("Private key generation failed: {reason}")]
    GenerationFailed { reason: String },
    
    #[error("Private key serialization failed: {reason}")]
    SerializationFailed { reason: String },
    
    #[error("Private key deserialization failed: {reason}")]
    DeserializationFailed { reason: String },
    
    #[error("Private key too weak: {reason}")]
    WeakKey { reason: String },
    
    #[error("Private key derivation failed: {reason}")]
    DerivationFailed { reason: String },
}

/// Errors specific to public key operations
#[derive(Error, Debug, Clone)]
pub enum PublicKeyError {
    #[error("Invalid public key format: {reason}")]
    InvalidFormat { reason: String },
    
    #[error("Public key verification failed: {reason}")]
    VerificationFailed { reason: String },
    
    #[error("Public key serialization failed: {reason}")]
    SerializationFailed { reason: String },
    
    #[error("Public key deserialization failed: {reason}")]
    DeserializationFailed { reason: String },
    
    #[error("Public key compression failed: {reason}")]
    CompressionFailed { reason: String },
    
    #[error("Unsupported public key algorithm: {algorithm}")]
    UnsupportedAlgorithm { algorithm: String },
}

/// Errors specific to signature operations
#[derive(Error, Debug, Clone)]
pub enum SignatureError {
    #[error("Signature creation failed: {reason}")]
    CreationFailed { reason: String },
    
    #[error("Signature verification failed: {reason}")]
    VerificationFailed { reason: String },
    
    #[error("Invalid signature format: {reason}")]
    InvalidFormat { reason: String },
    
    #[error("Signature serialization failed: {reason}")]
    SerializationFailed { reason: String },
    
    #[error("Signature deserialization failed: {reason}")]
    DeserializationFailed { reason: String },
    
    #[error("Signature too short: expected {expected}, got {actual}")]
    TooShort { expected: usize, actual: usize },
    
    #[error("Signature too long: expected {expected}, got {actual}")]
    TooLong { expected: usize, actual: usize },
    
    #[error("Signature algorithm mismatch: expected {expected}, got {actual}")]
    AlgorithmMismatch { expected: String, actual: String },
}

/// Errors specific to account management operations
#[derive(Error, Debug, Clone)]
pub enum AccountManagementError {
    #[error("Account creation failed: {reason}")]
    CreationFailed { reason: String },
    
    #[error("Account not found: {address}")]
    NotFound { address: AccountAddress },
    
    #[error("Account already exists: {address}")]
    AlreadyExists { address: AccountAddress },
    
    #[error("Invalid account address: {address}, reason: {reason}")]
    InvalidAddress { address: String, reason: String },
    
    #[error("Account locked: {address}, reason: {reason}")]
    Locked { address: AccountAddress, reason: String },
    
    #[error("Insufficient permissions for account: {address}")]
    InsufficientPermissions { address: AccountAddress },
    
    #[error("Account state inconsistent: {address}, reason: {reason}")]
    InconsistentState { address: AccountAddress, reason: String },
    
    #[error("Account operation timeout: {address}, operation: {operation}")]
    OperationTimeout { address: AccountAddress, operation: String },
}

/// Errors specific to authentication operations
#[derive(Error, Debug, Clone)]
pub enum AuthenticationError {
    #[error("Authentication failed: {reason}")]
    Failed { reason: String },
    
    #[error("Invalid authentication key: {reason}")]
    InvalidKey { reason: String },
    
    #[error("Authentication key derivation failed: {reason}")]
    KeyDerivationFailed { reason: String },
    
    #[error("Authentication scheme not supported: {scheme}")]
    UnsupportedScheme { scheme: String },
    
    #[error("Authentication expired: {reason}")]
    Expired { reason: String },
    
    #[error("Authentication challenge failed: {reason}")]
    ChallengeFailed { reason: String },
    
    #[error("Invalid authentication context: {reason}")]
    InvalidContext { reason: String },
}

/// Errors specific to multi-key operations
#[derive(Error, Debug, Clone)]
pub enum MultiKeyError {
    #[error("Insufficient signatures: required {required}, provided {provided}")]
    InsufficientSignatures { required: u8, provided: u8 },
    
    #[error("Invalid threshold: {threshold}, must be between 1 and {max_keys}")]
    InvalidThreshold { threshold: u8, max_keys: u8 },
    
    #[error("Too many keys: provided {provided}, maximum allowed {max_allowed}")]
    TooManyKeys { provided: usize, max_allowed: usize },
    
    #[error("Duplicate public key at index {index}")]
    DuplicateKey { index: usize },
    
    #[error("Invalid key weight: {weight}, must be between 1 and 255")]
    InvalidWeight { weight: u8 },
    
    #[error("Weight threshold not met: total weight {total_weight}, required {required_weight}")]
    WeightThresholdNotMet { total_weight: u16, required_weight: u16 },
    
    #[error("Key index out of bounds: {index}, total keys: {total_keys}")]
    KeyIndexOutOfBounds { index: usize, total_keys: usize },
    
    #[error("Multi-key aggregation failed: {reason}")]
    AggregationFailed { reason: String },
}

/// Error context for providing additional debugging information
#[derive(Debug, Clone)]
pub struct ErrorContext {
    pub operation: String,
    pub timestamp: std::time::SystemTime,
    pub additional_info: std::collections::HashMap<String, String>,
}

impl ErrorContext {
    pub fn new(operation: &str) -> Self {
        Self {
            operation: operation.to_string(),
            timestamp: std::time::SystemTime::now(),
            additional_info: std::collections::HashMap::new(),
        }
    }
    
    pub fn with_info(mut self, key: &str, value: &str) -> Self {
        self.additional_info.insert(key.to_string(), value.to_string());
        self
    }
}

/// Result type alias for account operations
pub type AccountResult<T> = Result<T, AccountError>;

/// Helper trait for adding context to errors
pub trait WithContext<T> {
    fn with_context(self, context: ErrorContext) -> AccountResult<T>;
    fn with_operation(self, operation: &str) -> AccountResult<T>;
}

impl<T, E> WithContext<T> for Result<T, E> 
where 
    E: Into<AccountError>
{
    fn with_context(self, context: ErrorContext) -> AccountResult<T> {
        self.map_err(|e| {
            let mut error = e.into();
            // Add context information to the error
            match &mut error {
                AccountError::Validation { message } => {
                    *message = format!("{} (operation: {})", message, context.operation);
                }
                AccountError::Configuration { message } => {
                    *message = format!("{} (operation: {})", message, context.operation);
                }
                _ => {}
            }
            error
        })
    }
    
    fn with_operation(self, operation: &str) -> AccountResult<T> {
        self.with_context(ErrorContext::new(operation))
    }
}

/// Validation result for input parameters
#[derive(Debug)]
pub struct ValidationResult {
    pub is_valid: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

impl ValidationResult {
    pub fn valid() -> Self {
        Self {
            is_valid: true,
            errors: Vec::new(),
            warnings: Vec::new(),
        }
    }
    
    pub fn invalid(error: String) -> Self {
        Self {
            is_valid: false,
            errors: vec![error],
            warnings: Vec::new(),
        }
    }
    
    pub fn with_error(mut self, error: String) -> Self {
        self.errors.push(error);
        self.is_valid = false;
        self
    }
    
    pub fn with_warning(mut self, warning: String) -> Self {
        self.warnings.push(warning);
        self
    }
    
    pub fn merge(mut self, other: ValidationResult) -> Self {
        self.errors.extend(other.errors);
        self.warnings.extend(other.warnings);
        self.is_valid = self.is_valid && other.is_valid;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_error_display() {
        let error = AccountError::PrivateKey(PrivateKeyError::InvalidFormat {
            reason: "Invalid length".to_string(),
        });
        assert!(error.to_string().contains("Private key error"));
        assert!(error.to_string().contains("Invalid length"));
    }
    
    #[test]
    fn test_validation_result() {
        let mut result = ValidationResult::valid();
        assert!(result.is_valid);
        
        result = result.with_error("Test error".to_string());
        assert!(!result.is_valid);
        assert_eq!(result.errors.len(), 1);
        
        result = result.with_warning("Test warning".to_string());
        assert_eq!(result.warnings.len(), 1);
    }
    
    #[test]
    fn test_error_context() {
        let context = ErrorContext::new("test_operation")
            .with_info("key1", "value1")
            .with_info("key2", "value2");
        
        assert_eq!(context.operation, "test_operation");
        assert_eq!(context.additional_info.len(), 2);
    }
    
    #[test]
    fn test_with_context_trait() {
        let result: Result<i32, AccountError> = Err(AccountError::Validation {
            message: "Test error".to_string(),
        });
        
        let result_with_context = result.with_operation("test_operation");
        assert!(result_with_context.is_err());
    }
}