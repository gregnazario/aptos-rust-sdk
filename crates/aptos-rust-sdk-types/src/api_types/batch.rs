//! Batch transaction processing types
//!
//! This module provides types for handling multiple transactions in batches,
//! optimizing for throughput and reducing round-trip overhead.

use crate::api_types::transaction::SignedTransaction;
use serde::{Deserialize, Serialize};

/// Batch transaction request containing multiple signed transactions
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchTransactionRequest {
    /// List of signed transactions to submit
    pub transactions: Vec<SignedTransaction>,
    /// Optional metadata for the batch
    pub metadata: Option<BatchMetadata>,
}

/// Metadata for batch transaction processing
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchMetadata {
    /// Batch identifier for tracking
    pub batch_id: Option<String>,
    /// Priority level for batch processing
    pub priority: BatchPriority,
    /// Whether to fail the entire batch if any transaction fails
    pub fail_fast: bool,
    /// Maximum time to wait for batch completion (in seconds)
    pub timeout_seconds: Option<u64>,
}

/// Priority levels for batch processing
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BatchPriority {
    Low,
    Normal,
    High,
    Critical,
}

/// Response from batch transaction submission
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchTransactionResponse {
    /// Batch identifier for tracking
    pub batch_id: String,
    /// Number of transactions successfully submitted
    pub submitted_count: u64,
    /// Number of transactions that failed submission
    pub failed_count: u64,
    /// Individual transaction results
    pub transaction_results: Vec<TransactionSubmissionResult>,
    /// Overall batch status
    pub batch_status: BatchStatus,
    /// Estimated completion time
    pub estimated_completion: Option<u64>,
}

/// Result of individual transaction submission within a batch
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionSubmissionResult {
    /// Transaction hash if successfully submitted
    pub transaction_hash: Option<String>,
    /// Submission status
    pub status: TransactionSubmissionStatus,
    /// Error message if submission failed
    pub error_message: Option<String>,
    /// Position in the original batch
    pub batch_index: usize,
}

/// Status of individual transaction submission
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TransactionSubmissionStatus {
    /// Transaction was successfully submitted to mempool
    Submitted,
    /// Transaction submission failed
    Failed,
    /// Transaction is pending validation
    Pending,
    /// Transaction was rejected
    Rejected,
}

/// Overall batch processing status
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BatchStatus {
    /// Batch is being processed
    Processing,
    /// All transactions in batch completed successfully
    Completed,
    /// Some transactions failed but batch completed
    PartiallyCompleted,
    /// Batch failed completely
    Failed,
    /// Batch was cancelled
    Cancelled,
}

/// Request to query batch status
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchStatusRequest {
    /// Batch identifier to query
    pub batch_id: String,
    /// Whether to include detailed transaction status
    pub include_transaction_details: bool,
}

/// Detailed batch status response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchStatusResponse {
    /// Batch identifier
    pub batch_id: String,
    /// Current batch status
    pub status: BatchStatus,
    /// Progress information
    pub progress: BatchProgress,
    /// Transaction execution results (if available)
    pub transaction_results: Option<Vec<TransactionExecutionResult>>,
    /// Batch creation timestamp
    pub created_at: u64,
    /// Last update timestamp
    pub updated_at: u64,
}

/// Progress tracking for batch execution
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchProgress {
    /// Total number of transactions in batch
    pub total_transactions: u64,
    /// Number of transactions submitted to mempool
    pub submitted_transactions: u64,
    /// Number of transactions confirmed on chain
    pub confirmed_transactions: u64,
    /// Number of failed transactions
    pub failed_transactions: u64,
    /// Completion percentage (0-100)
    pub completion_percentage: f32,
}

/// Result of transaction execution on the blockchain
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionExecutionResult {
    /// Transaction hash
    pub transaction_hash: String,
    /// Execution status
    pub execution_status: TransactionExecutionStatus,
    /// Gas used for execution
    pub gas_used: Option<u64>,
    /// Error details if execution failed
    pub error_details: Option<String>,
    /// Block version where transaction was included
    pub version: Option<u64>,
    /// Transaction confirmation timestamp
    pub confirmed_at: Option<u64>,
}

/// Status of transaction execution on blockchain
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TransactionExecutionStatus {
    /// Transaction executed successfully
    Success,
    /// Transaction execution failed
    Failed,
    /// Transaction is pending in mempool
    Pending,
    /// Transaction was included but execution failed
    ExecutionFailed,
    /// Transaction was dropped from mempool
    Dropped,
}

/// Configuration for batch transaction processing
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchConfig {
    /// Maximum number of transactions per batch
    pub max_batch_size: usize,
    /// Maximum wait time for batch assembly (in milliseconds)
    pub max_batch_wait_time_ms: u64,
    /// Whether to enable automatic batching
    pub auto_batching_enabled: bool,
    /// Retry policy for failed transactions
    pub retry_policy: RetryPolicy,
}

/// Retry policy for failed transactions
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetryPolicy {
    /// Maximum number of retry attempts
    pub max_retries: u32,
    /// Base delay between retries (in milliseconds)
    pub base_delay_ms: u64,
    /// Exponential backoff multiplier
    pub backoff_multiplier: f32,
    /// Maximum delay between retries (in milliseconds)
    pub max_delay_ms: u64,
}

/// Batch transaction builder for constructing batches
#[derive(Debug, Clone)]
pub struct BatchTransactionBuilder {
    transactions: Vec<SignedTransaction>,
    metadata: BatchMetadata,
}

impl BatchTransactionBuilder {
    /// Create a new batch transaction builder
    pub fn new() -> Self {
        Self {
            transactions: Vec::new(),
            metadata: BatchMetadata {
                batch_id: None,
                priority: BatchPriority::Normal,
                fail_fast: false,
                timeout_seconds: None,
            },
        }
    }

    /// Add a transaction to the batch
    pub fn add_transaction(mut self, transaction: SignedTransaction) -> Self {
        self.transactions.push(transaction);
        self
    }

    /// Add multiple transactions to the batch
    pub fn add_transactions(mut self, transactions: Vec<SignedTransaction>) -> Self {
        self.transactions.extend(transactions);
        self
    }

    /// Set batch priority
    pub fn with_priority(mut self, priority: BatchPriority) -> Self {
        self.metadata.priority = priority;
        self
    }

    /// Set batch ID
    pub fn with_batch_id(mut self, batch_id: String) -> Self {
        self.metadata.batch_id = Some(batch_id);
        self
    }

    /// Enable fail-fast mode
    pub fn with_fail_fast(mut self, fail_fast: bool) -> Self {
        self.metadata.fail_fast = fail_fast;
        self
    }

    /// Set timeout for batch processing
    pub fn with_timeout(mut self, timeout_seconds: u64) -> Self {
        self.metadata.timeout_seconds = Some(timeout_seconds);
        self
    }

    /// Build the batch transaction request
    pub fn build(self) -> BatchTransactionRequest {
        BatchTransactionRequest {
            transactions: self.transactions,
            metadata: Some(self.metadata),
        }
    }
}

impl Default for BatchTransactionBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl Default for BatchPriority {
    fn default() -> Self {
        BatchPriority::Normal
    }
}

impl Default for BatchConfig {
    fn default() -> Self {
        Self {
            max_batch_size: 100,
            max_batch_wait_time_ms: 1000,
            auto_batching_enabled: true,
            retry_policy: RetryPolicy::default(),
        }
    }
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: 3,
            base_delay_ms: 1000,
            backoff_multiplier: 2.0,
            max_delay_ms: 30000,
        }
    }
}

/// Utility functions for batch processing
impl BatchTransactionRequest {
    /// Create a simple batch with default metadata
    pub fn new(transactions: Vec<SignedTransaction>) -> Self {
        Self {
            transactions,
            metadata: Some(BatchMetadata {
                batch_id: None,
                priority: BatchPriority::Normal,
                fail_fast: false,
                timeout_seconds: None,
            }),
        }
    }

    /// Get the number of transactions in the batch
    pub fn transaction_count(&self) -> usize {
        self.transactions.len()
    }

    /// Check if the batch is empty
    pub fn is_empty(&self) -> bool {
        self.transactions.is_empty()
    }
}

impl BatchStatusResponse {
    /// Check if the batch is complete
    pub fn is_complete(&self) -> bool {
        matches!(
            self.status,
            BatchStatus::Completed
                | BatchStatus::PartiallyCompleted
                | BatchStatus::Failed
                | BatchStatus::Cancelled
        )
    }

    /// Get the success rate as a percentage
    pub fn success_rate(&self) -> f32 {
        if self.progress.total_transactions == 0 {
            return 0.0;
        }
        (self.progress.confirmed_transactions as f32 / self.progress.total_transactions as f32)
            * 100.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api_types::{
        address::AccountAddress,
        chain_id::ChainId,
        module_id::ModuleId,
        transaction::{EntryFunction, RawTransaction, TransactionPayload},
        transaction_authenticator::TransactionAuthenticator,
    };
    use std::str::FromStr;

    fn create_test_transaction() -> SignedTransaction {
        let sender = AccountAddress::from_str("0x1").unwrap();
        let payload = TransactionPayload::EntryFunction(EntryFunction::new(
            ModuleId::new(AccountAddress::ONE, "test".to_string()),
            "test_function".to_string(),
            vec![],
            vec![],
        ));

        let raw_txn =
            RawTransaction::new(sender, 0, payload, 1000, 100, 1650000000, ChainId::Testnet);

        SignedTransaction::new(
            raw_txn,
            TransactionAuthenticator::single_sender(
                crate::api_types::transaction_authenticator::AccountAuthenticator::no_authenticator(
                ),
            ),
        )
    }

    #[test]
    fn test_batch_priority_ordering() {
        assert_ne!(BatchPriority::Low, BatchPriority::High);
        assert_eq!(BatchPriority::Normal, BatchPriority::Normal);
        assert_ne!(BatchPriority::Critical, BatchPriority::Low);
    }

    #[test]
    fn test_batch_priority_default() {
        assert_eq!(BatchPriority::default(), BatchPriority::Normal);
    }

    #[test]
    fn test_batch_metadata_creation() {
        let metadata = BatchMetadata {
            batch_id: Some("test_batch_123".to_string()),
            priority: BatchPriority::High,
            fail_fast: true,
            timeout_seconds: Some(300),
        };

        assert_eq!(metadata.batch_id, Some("test_batch_123".to_string()));
        assert_eq!(metadata.priority, BatchPriority::High);
        assert!(metadata.fail_fast);
        assert_eq!(metadata.timeout_seconds, Some(300));
    }

    #[test]
    fn test_batch_transaction_builder() {
        let tx1 = create_test_transaction();
        let tx2 = create_test_transaction();

        let batch = BatchTransactionBuilder::new()
            .add_transaction(tx1)
            .add_transaction(tx2)
            .with_priority(BatchPriority::High)
            .with_batch_id("test_batch".to_string())
            .with_fail_fast(true)
            .with_timeout(600)
            .build();

        assert_eq!(batch.transactions.len(), 2);
        assert!(batch.metadata.is_some());

        let metadata = batch.metadata.unwrap();
        assert_eq!(metadata.batch_id, Some("test_batch".to_string()));
        assert_eq!(metadata.priority, BatchPriority::High);
        assert!(metadata.fail_fast);
        assert_eq!(metadata.timeout_seconds, Some(600));
    }

    #[test]
    fn test_batch_transaction_builder_add_multiple() {
        let transactions = vec![create_test_transaction(), create_test_transaction()];

        let batch = BatchTransactionBuilder::new()
            .add_transactions(transactions)
            .build();

        assert_eq!(batch.transactions.len(), 2);
    }

    #[test]
    fn test_batch_transaction_request_new() {
        let transactions = vec![create_test_transaction()];
        let batch = BatchTransactionRequest::new(transactions);

        assert_eq!(batch.transaction_count(), 1);
        assert!(!batch.is_empty());
        assert!(batch.metadata.is_some());
        assert_eq!(batch.metadata.unwrap().priority, BatchPriority::Normal);
    }

    #[test]
    fn test_batch_transaction_request_empty() {
        let batch = BatchTransactionRequest::new(vec![]);

        assert_eq!(batch.transaction_count(), 0);
        assert!(batch.is_empty());
    }

    #[test]
    fn test_transaction_submission_status() {
        assert_eq!(
            TransactionSubmissionStatus::Submitted,
            TransactionSubmissionStatus::Submitted
        );
        assert_ne!(
            TransactionSubmissionStatus::Failed,
            TransactionSubmissionStatus::Submitted
        );
        assert_ne!(
            TransactionSubmissionStatus::Pending,
            TransactionSubmissionStatus::Rejected
        );
    }

    #[test]
    fn test_batch_status() {
        assert_eq!(BatchStatus::Processing, BatchStatus::Processing);
        assert_ne!(BatchStatus::Completed, BatchStatus::Failed);
        assert_ne!(BatchStatus::PartiallyCompleted, BatchStatus::Cancelled);
    }

    #[test]
    fn test_transaction_execution_status() {
        assert_eq!(
            TransactionExecutionStatus::Success,
            TransactionExecutionStatus::Success
        );
        assert_ne!(
            TransactionExecutionStatus::Failed,
            TransactionExecutionStatus::Success
        );
        assert_ne!(
            TransactionExecutionStatus::Pending,
            TransactionExecutionStatus::Dropped
        );
    }

    #[test]
    fn test_batch_config_default() {
        let config = BatchConfig::default();

        assert_eq!(config.max_batch_size, 100);
        assert_eq!(config.max_batch_wait_time_ms, 1000);
        assert!(config.auto_batching_enabled);
        assert_eq!(config.retry_policy.max_retries, 3);
    }

    #[test]
    fn test_retry_policy_default() {
        let policy = RetryPolicy::default();

        assert_eq!(policy.max_retries, 3);
        assert_eq!(policy.base_delay_ms, 1000);
        assert_eq!(policy.backoff_multiplier, 2.0);
        assert_eq!(policy.max_delay_ms, 30000);
    }

    #[test]
    fn test_batch_progress() {
        let progress = BatchProgress {
            total_transactions: 100,
            submitted_transactions: 90,
            confirmed_transactions: 80,
            failed_transactions: 5,
            completion_percentage: 85.0,
        };

        assert_eq!(progress.total_transactions, 100);
        assert_eq!(progress.confirmed_transactions, 80);
        assert_eq!(progress.failed_transactions, 5);
        assert_eq!(progress.completion_percentage, 85.0);
    }

    #[test]
    fn test_batch_status_response_is_complete() {
        let mut response = BatchStatusResponse {
            batch_id: "test".to_string(),
            status: BatchStatus::Processing,
            progress: BatchProgress {
                total_transactions: 10,
                submitted_transactions: 10,
                confirmed_transactions: 5,
                failed_transactions: 0,
                completion_percentage: 50.0,
            },
            transaction_results: None,
            created_at: 1650000000,
            updated_at: 1650000100,
        };

        // Processing should not be complete
        assert!(!response.is_complete());

        // Completed should be complete
        response.status = BatchStatus::Completed;
        assert!(response.is_complete());

        // PartiallyCompleted should be complete
        response.status = BatchStatus::PartiallyCompleted;
        assert!(response.is_complete());

        // Failed should be complete
        response.status = BatchStatus::Failed;
        assert!(response.is_complete());

        // Cancelled should be complete
        response.status = BatchStatus::Cancelled;
        assert!(response.is_complete());
    }

    #[test]
    fn test_batch_status_response_success_rate() {
        let response = BatchStatusResponse {
            batch_id: "test".to_string(),
            status: BatchStatus::PartiallyCompleted,
            progress: BatchProgress {
                total_transactions: 10,
                submitted_transactions: 10,
                confirmed_transactions: 8,
                failed_transactions: 2,
                completion_percentage: 100.0,
            },
            transaction_results: None,
            created_at: 1650000000,
            updated_at: 1650000100,
        };

        assert_eq!(response.success_rate(), 80.0);
    }

    #[test]
    fn test_batch_status_response_success_rate_zero_total() {
        let response = BatchStatusResponse {
            batch_id: "test".to_string(),
            status: BatchStatus::Failed,
            progress: BatchProgress {
                total_transactions: 0,
                submitted_transactions: 0,
                confirmed_transactions: 0,
                failed_transactions: 0,
                completion_percentage: 0.0,
            },
            transaction_results: None,
            created_at: 1650000000,
            updated_at: 1650000100,
        };

        assert_eq!(response.success_rate(), 0.0);
    }

    #[test]
    fn test_transaction_submission_result() {
        let result = TransactionSubmissionResult {
            transaction_hash: Some("0xabc123".to_string()),
            status: TransactionSubmissionStatus::Submitted,
            error_message: None,
            batch_index: 0,
        };

        assert_eq!(result.transaction_hash, Some("0xabc123".to_string()));
        assert_eq!(result.status, TransactionSubmissionStatus::Submitted);
        assert_eq!(result.error_message, None);
        assert_eq!(result.batch_index, 0);
    }

    #[test]
    fn test_transaction_submission_result_failed() {
        let result = TransactionSubmissionResult {
            transaction_hash: None,
            status: TransactionSubmissionStatus::Failed,
            error_message: Some("Invalid signature".to_string()),
            batch_index: 2,
        };

        assert_eq!(result.transaction_hash, None);
        assert_eq!(result.status, TransactionSubmissionStatus::Failed);
        assert_eq!(result.error_message, Some("Invalid signature".to_string()));
        assert_eq!(result.batch_index, 2);
    }

    #[test]
    fn test_transaction_execution_result() {
        let result = TransactionExecutionResult {
            transaction_hash: "0xdef456".to_string(),
            execution_status: TransactionExecutionStatus::Success,
            gas_used: Some(2000),
            error_details: None,
            version: Some(12345),
            confirmed_at: Some(1650000200),
        };

        assert_eq!(result.transaction_hash, "0xdef456");
        assert_eq!(result.execution_status, TransactionExecutionStatus::Success);
        assert_eq!(result.gas_used, Some(2000));
        assert_eq!(result.version, Some(12345));
        assert_eq!(result.confirmed_at, Some(1650000200));
    }

    #[test]
    fn test_batch_status_request() {
        let request = BatchStatusRequest {
            batch_id: "batch_123".to_string(),
            include_transaction_details: true,
        };

        assert_eq!(request.batch_id, "batch_123");
        assert!(request.include_transaction_details);
    }

    #[test]
    fn test_serialization_deserialization() {
        let batch = BatchTransactionBuilder::new()
            .with_priority(BatchPriority::High)
            .with_batch_id("test".to_string())
            .build();

        let serialized = serde_json::to_string(&batch).unwrap();
        let deserialized: BatchTransactionRequest = serde_json::from_str(&serialized).unwrap();

        assert_eq!(batch.transactions.len(), deserialized.transactions.len());
        assert_eq!(
            batch.metadata.as_ref().unwrap().priority,
            deserialized.metadata.as_ref().unwrap().priority
        );
    }

    #[test]
    fn test_batch_transaction_response() {
        let response = BatchTransactionResponse {
            batch_id: "batch_456".to_string(),
            submitted_count: 8,
            failed_count: 2,
            transaction_results: vec![],
            batch_status: BatchStatus::PartiallyCompleted,
            estimated_completion: Some(1650000300),
        };

        assert_eq!(response.batch_id, "batch_456");
        assert_eq!(response.submitted_count, 8);
        assert_eq!(response.failed_count, 2);
        assert_eq!(response.batch_status, BatchStatus::PartiallyCompleted);
        assert_eq!(response.estimated_completion, Some(1650000300));
    }

    #[test]
    fn test_edge_cases() {
        // Test maximum values
        let config = BatchConfig {
            max_batch_size: usize::MAX,
            max_batch_wait_time_ms: u64::MAX,
            auto_batching_enabled: false,
            retry_policy: RetryPolicy {
                max_retries: u32::MAX,
                base_delay_ms: u64::MAX,
                backoff_multiplier: f32::MAX,
                max_delay_ms: u64::MAX,
            },
        };

        assert_eq!(config.max_batch_size, usize::MAX);
        assert_eq!(config.retry_policy.max_retries, u32::MAX);

        // Test progress with all transactions failed
        let progress = BatchProgress {
            total_transactions: 10,
            submitted_transactions: 10,
            confirmed_transactions: 0,
            failed_transactions: 10,
            completion_percentage: 100.0,
        };

        assert_eq!(progress.confirmed_transactions, 0);
        assert_eq!(progress.failed_transactions, 10);
    }
}
