//! Comprehensive error types for transaction operations
//! 
//! This module provides domain-specific error types for transaction building,
//! submission, simulation, and management workflows with detailed context.

use thiserror::Error;
use aptos_rust_sdk_types::api_types::address::AccountAddress;

/// Comprehensive error type for all transaction-related operations
#[derive(Error, Debug, Clone)]
pub enum TransactionError {
    /// Errors related to transaction building
    #[error("Transaction builder error: {0}")]
    Builder(#[from] TransactionBuilderError),
    
    /// Errors related to transaction submission
    #[error("Transaction submission error: {0}")]
    Submission(#[from] TransactionSubmissionError),
    
    /// Errors related to transaction simulation
    #[error("Transaction simulation error: {0}")]
    Simulation(#[from] TransactionSimulationError),
    
    /// Errors related to transaction validation
    #[error("Transaction validation error: {0}")]
    Validation(#[from] TransactionValidationError),
    
    /// Errors related to transaction argument handling
    #[error("Transaction argument error: {0}")]
    Argument(#[from] TransactionArgumentError),
    
    /// Errors related to batch operations
    #[error("Batch transaction error: {0}")]
    Batch(#[from] BatchTransactionError),
    
    /// Errors related to transaction gas estimation
    #[error("Gas estimation error: {0}")]
    GasEstimation(#[from] GasEstimationError),
    
    /// Generic transaction processing errors
    #[error("Transaction processing error: {message}")]
    Processing { message: String },
    
    /// Configuration errors
    #[error("Transaction configuration error: {message}")]
    Configuration { message: String },
}

/// Errors specific to transaction building
#[derive(Error, Debug, Clone)]
pub enum TransactionBuilderError {
    #[error("Missing required field: {field}")]
    MissingField { field: String },
    
    #[error("Invalid sender address: {address}, reason: {reason}")]
    InvalidSender { address: String, reason: String },
    
    #[error("Invalid sequence number: {sequence_number}, reason: {reason}")]
    InvalidSequenceNumber { sequence_number: u64, reason: String },
    
    #[error("Invalid gas unit price: {gas_price}, reason: {reason}")]
    InvalidGasPrice { gas_price: u64, reason: String },
    
    #[error("Invalid max gas amount: {max_gas}, reason: {reason}")]
    InvalidMaxGas { max_gas: u64, reason: String },
    
    #[error("Invalid expiration timestamp: {expiration}, reason: {reason}")]
    InvalidExpiration { expiration: u64, reason: String },
    
    #[error("Invalid chain ID: {chain_id}")]
    InvalidChainId { chain_id: u8 },
    
    #[error("Entry function build failed: {reason}")]
    EntryFunctionFailed { reason: String },
    
    #[error("Script build failed: {reason}")]
    ScriptFailed { reason: String },
    
    #[error("Multisig transaction build failed: {reason}")]
    MultisigFailed { reason: String },
    
    #[error("Transaction serialization failed: {reason}")]
    SerializationFailed { reason: String },
}

/// Errors specific to transaction submission
#[derive(Error, Debug, Clone)]
pub enum TransactionSubmissionError {
    #[error("Transaction rejected by mempool: {reason}")]
    MempoolRejection { reason: String },
    
    #[error("Transaction execution failed: {reason}")]
    ExecutionFailed { reason: String },
    
    #[error("Insufficient account balance: required {required}, available {available}")]
    InsufficientBalance { required: u64, available: u64 },
    
    #[error("Invalid transaction signature: {reason}")]
    InvalidSignature { reason: String },
    
    #[error("Transaction expired: {expiration_time}")]
    Expired { expiration_time: u64 },
    
    #[error("Sequence number too old: expected {expected}, got {actual}")]
    SequenceNumberTooOld { expected: u64, actual: u64 },
    
    #[error("Sequence number too new: expected {expected}, got {actual}")]
    SequenceNumberTooNew { expected: u64, actual: u64 },
    
    #[error("Gas limit exceeded: used {used}, limit {limit}")]
    GasLimitExceeded { used: u64, limit: u64 },
    
    #[error("Transaction timeout: waited {duration_ms}ms")]
    Timeout { duration_ms: u64 },
    
    #[error("Network error during submission: {reason}")]
    NetworkError { reason: String },
}

/// Errors specific to transaction simulation
#[derive(Error, Debug, Clone)]
pub enum TransactionSimulationError {
    #[error("Simulation failed: {reason}")]
    Failed { reason: String },
    
    #[error("Invalid simulation parameters: {reason}")]
    InvalidParameters { reason: String },
    
    #[error("Simulation timeout: {duration_ms}ms")]
    Timeout { duration_ms: u64 },
    
    #[error("Simulation gas estimation failed: {reason}")]
    GasEstimationFailed { reason: String },
    
    #[error("Simulation result parsing failed: {reason}")]
    ResultParsingFailed { reason: String },
    
    #[error("Move VM error during simulation: {reason}")]
    VmError { reason: String },
}

/// Errors specific to transaction validation
#[derive(Error, Debug, Clone)]
pub enum TransactionValidationError {
    #[error("Invalid transaction format: {reason}")]
    InvalidFormat { reason: String },
    
    #[error("Transaction size too large: {size} bytes, maximum {max_size} bytes")]
    TooLarge { size: usize, max_size: usize },
    
    #[error("Invalid module address: {address}")]
    InvalidModuleAddress { address: String },
    
    #[error("Invalid function name: {function_name}")]
    InvalidFunctionName { function_name: String },
    
    #[error("Invalid type arguments: {reason}")]
    InvalidTypeArguments { reason: String },
    
    #[error("Invalid transaction arguments: {reason}")]
    InvalidArguments { reason: String },
    
    #[error("Unsupported transaction type: {transaction_type}")]
    UnsupportedType { transaction_type: String },
    
    #[error("Transaction integrity check failed: {reason}")]
    IntegrityCheckFailed { reason: String },
}

/// Errors specific to transaction argument handling
#[derive(Error, Debug, Clone)]
pub enum TransactionArgumentError {
    #[error("Argument serialization failed: {argument_index}, reason: {reason}")]
    SerializationFailed { argument_index: usize, reason: String },
    
    #[error("Argument deserialization failed: {argument_index}, reason: {reason}")]
    DeserializationFailed { argument_index: usize, reason: String },
    
    #[error("Invalid argument type: expected {expected}, got {actual}")]
    InvalidType { expected: String, actual: String },
    
    #[error("Argument count mismatch: expected {expected}, got {actual}")]
    CountMismatch { expected: usize, actual: usize },
    
    #[error("Argument value out of range: {value}, valid range: {min}-{max}")]
    OutOfRange { value: String, min: String, max: String },
    
    #[error("Invalid argument format: {argument}, reason: {reason}")]
    InvalidFormat { argument: String, reason: String },
    
    #[error("Argument conversion failed: from {from_type} to {to_type}, reason: {reason}")]
    ConversionFailed { from_type: String, to_type: String, reason: String },
}

/// Errors specific to batch transaction operations
#[derive(Error, Debug, Clone)]
pub enum BatchTransactionError {
    #[error("Batch size too large: {size}, maximum allowed: {max_size}")]
    TooLarge { size: usize, max_size: usize },
    
    #[error("Batch contains invalid transaction at index {index}: {reason}")]
    InvalidTransaction { index: usize, reason: String },
    
    #[error("Batch submission partially failed: {successful} succeeded, {failed} failed")]
    PartialFailure { successful: usize, failed: usize },
    
    #[error("Batch dependency resolution failed: {reason}")]
    DependencyResolutionFailed { reason: String },
    
    #[error("Batch priority conflict: transaction {index} has conflicting priority")]
    PriorityConflict { index: usize },
    
    #[error("Batch timeout: {duration_ms}ms")]
    Timeout { duration_ms: u64 },
    
    #[error("Batch retry limit exceeded: {attempts} attempts")]
    RetryLimitExceeded { attempts: usize },
    
    #[error("Batch resource conflict: transactions {tx1} and {tx2} conflict")]
    ResourceConflict { tx1: usize, tx2: usize },
}

/// Errors specific to gas estimation
#[derive(Error, Debug, Clone)]
pub enum GasEstimationError {
    #[error("Gas estimation failed: {reason}")]
    EstimationFailed { reason: String },
    
    #[error("Gas price retrieval failed: {reason}")]
    PriceRetrievalFailed { reason: String },
    
    #[error("Gas estimation timeout: {duration_ms}ms")]
    Timeout { duration_ms: u64 },
    
    #[error("Invalid gas parameters: {reason}")]
    InvalidParameters { reason: String },
    
    #[error("Gas estimation not available for transaction type: {transaction_type}")]
    NotAvailable { transaction_type: String },
    
    #[error("Gas estimation result invalid: {reason}")]
    InvalidResult { reason: String },
}

/// Error context for providing additional debugging information
#[derive(Debug, Clone)]
pub struct TransactionErrorContext {
    pub transaction_hash: Option<String>,
    pub sender: Option<AccountAddress>,
    pub sequence_number: Option<u64>,
    pub operation: String,
    pub timestamp: std::time::SystemTime,
    pub additional_info: std::collections::HashMap<String, String>,
}

impl TransactionErrorContext {
    pub fn new(operation: &str) -> Self {
        Self {
            transaction_hash: None,
            sender: None,
            sequence_number: None,
            operation: operation.to_string(),
            timestamp: std::time::SystemTime::now(),
            additional_info: std::collections::HashMap::new(),
        }
    }
    
    pub fn with_hash(mut self, hash: String) -> Self {
        self.transaction_hash = Some(hash);
        self
    }
    
    pub fn with_sender(mut self, sender: AccountAddress) -> Self {
        self.sender = Some(sender);
        self
    }
    
    pub fn with_sequence_number(mut self, seq_num: u64) -> Self {
        self.sequence_number = Some(seq_num);
        self
    }
    
    pub fn with_info(mut self, key: &str, value: &str) -> Self {
        self.additional_info.insert(key.to_string(), value.to_string());
        self
    }
}

/// Result type alias for transaction operations
pub type TransactionResult<T> = Result<T, TransactionError>;

/// Helper trait for adding context to transaction errors
pub trait WithTransactionContext<T> {
    fn with_context(self, context: TransactionErrorContext) -> TransactionResult<T>;
    fn with_operation(self, operation: &str) -> TransactionResult<T>;
    fn with_transaction_hash(self, hash: &str) -> TransactionResult<T>;
}

impl<T, E> WithTransactionContext<T> for Result<T, E> 
where 
    E: Into<TransactionError>
{
    fn with_context(self, context: TransactionErrorContext) -> TransactionResult<T> {
        self.map_err(|e| {
            let mut error = e.into();
            // Add context information to the error
            match &mut error {
                TransactionError::Processing { message } => {
                    *message = format!("{} (operation: {})", message, context.operation);
                }
                TransactionError::Configuration { message } => {
                    *message = format!("{} (operation: {})", message, context.operation);
                }
                _ => {}
            }
            error
        })
    }
    
    fn with_operation(self, operation: &str) -> TransactionResult<T> {
        self.with_context(TransactionErrorContext::new(operation))
    }
    
    fn with_transaction_hash(self, hash: &str) -> TransactionResult<T> {
        self.with_context(TransactionErrorContext::new("").with_hash(hash.to_string()))
    }
}

/// Transaction validation result
#[derive(Debug)]
pub struct TransactionValidationResult {
    pub is_valid: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub estimated_gas: Option<u64>,
    pub estimated_gas_price: Option<u64>,
}

impl TransactionValidationResult {
    pub fn valid() -> Self {
        Self {
            is_valid: true,
            errors: Vec::new(),
            warnings: Vec::new(),
            estimated_gas: None,
            estimated_gas_price: None,
        }
    }
    
    pub fn invalid(error: String) -> Self {
        Self {
            is_valid: false,
            errors: vec![error],
            warnings: Vec::new(),
            estimated_gas: None,
            estimated_gas_price: None,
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
    
    pub fn with_gas_estimate(mut self, gas: u64, gas_price: u64) -> Self {
        self.estimated_gas = Some(gas);
        self.estimated_gas_price = Some(gas_price);
        self
    }
    
    pub fn merge(mut self, other: TransactionValidationResult) -> Self {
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
    fn test_transaction_error_display() {
        let error = TransactionError::Builder(TransactionBuilderError::MissingField {
            field: "sender".to_string(),
        });
        assert!(error.to_string().contains("Transaction builder error"));
        assert!(error.to_string().contains("sender"));
    }
    
    #[test]
    fn test_transaction_validation_result() {
        let mut result = TransactionValidationResult::valid();
        assert!(result.is_valid);
        
        result = result.with_error("Test error".to_string());
        assert!(!result.is_valid);
        assert_eq!(result.errors.len(), 1);
        
        result = result.with_gas_estimate(1000, 100);
        assert_eq!(result.estimated_gas, Some(1000));
        assert_eq!(result.estimated_gas_price, Some(100));
    }
    
    #[test]
    fn test_transaction_error_context() {
        let context = TransactionErrorContext::new("test_operation")
            .with_hash("0x123".to_string())
            .with_info("key1", "value1");
        
        assert_eq!(context.operation, "test_operation");
        assert_eq!(context.transaction_hash, Some("0x123".to_string()));
        assert_eq!(context.additional_info.len(), 1);
    }
    
    #[test]
    fn test_with_transaction_context_trait() {
        let result: Result<i32, TransactionError> = Err(TransactionError::Processing {
            message: "Test error".to_string(),
        });
        
        let result_with_context = result.with_operation("test_operation");
        assert!(result_with_context.is_err());
    }
}