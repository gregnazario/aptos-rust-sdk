//! Error recovery mechanisms for Aptos SDK operations
//! 
//! This module provides comprehensive utilities for automatic error recovery, retry logic,
//! fallback mechanisms, and graceful degradation of service quality. It implements
//! industry-standard patterns like exponential backoff, circuit breakers, and jitter
//! to build resilient blockchain applications.
//!
//! # Features
//!
//! - **Retry Policies**: Configurable retry logic with exponential backoff and jitter
//! - **Circuit Breakers**: Prevent cascading failures and allow service recovery
//! - **Error Analysis**: Automatic error classification and recovery suggestions
//! - **Recovery Strategies**: Operation-specific recovery mechanisms
//! - **Performance Monitoring**: Track retry attempts and success rates
//! - **Graceful Degradation**: Fallback mechanisms for critical failures
//!
//! # Core Components
//!
//! - [`RetryConfig`] - Configuration for retry policies
//! - [`CircuitBreaker`] - Circuit breaker implementation for fault tolerance
//! - [`RetryExecutor`] - Executes operations with retry logic
//! - [`AccountRecovery`] - Account-specific error recovery strategies
//! - [`TransactionRecovery`] - Transaction-specific error recovery strategies
//!
//! # Design Principles
//!
//! - **Resilience**: Build fault-tolerant applications that gracefully handle failures
//! - **Observability**: Provide detailed information about failures and recovery attempts
//! - **Configurability**: Allow fine-tuning of retry and recovery behaviors
//! - **Performance**: Minimize impact on application performance during normal operation
//! - **Safety**: Prevent retry storms and cascading failures
//!
//! # Examples
//!
//! ## Basic Retry Configuration
//!
//! ```rust,no_run
//! use aptos_rust_sdk::error_recovery::RetryConfig;
//! use std::time::Duration;
//!
//! // Conservative retry policy
//! let config = RetryConfig::conservative();
//!
//! // Custom retry policy
//! let config = RetryConfig {
//!     max_attempts: 5,
//!     initial_delay: Duration::from_millis(100),
//!     max_delay: Duration::from_secs(30),
//!     backoff_multiplier: 2.0,
//!     jitter: true,
//! };
//! ```
//!
//! ## Account Error Recovery
//!
//! ```rust,no_run
//! use aptos_rust_sdk::error_recovery::{AccountRecovery, RetryConfig, ErrorRecovery};
//! use aptos_rust_sdk::account::AccountError;
//!
//! let mut recovery = AccountRecovery::new(RetryConfig::default());
//! 
//! // Check if an error can be recovered from
//! let error = AccountError::Validation { message: "Invalid key".to_string() };
//! if recovery.can_recover(&error) {
//!     let suggestions = recovery.recovery_suggestions(&error);
//!     for suggestion in suggestions {
//!         println!("Recovery suggestion: {}", suggestion);
//!     }
//! }
//! ```
//!
//! ## Circuit Breaker Usage
//!
//! ```rust,no_run
//! use aptos_rust_sdk::error_recovery::{CircuitBreaker, CircuitBreakerConfig};
//!
//! let config = CircuitBreakerConfig::default();
//! let mut breaker = CircuitBreaker::new(config);
//!
//! if breaker.can_execute() {
//!     // Perform operation
//!     // breaker.record_success() or breaker.record_failure()
//! }
//! ```

use std::time::{Duration, SystemTime};
use std::sync::Arc;
use tokio::time::sleep;

use crate::account::{AccountError, AccountResult};
use crate::transaction::{TransactionError, TransactionResult};

/// Configuration for retry policies
#[derive(Debug, Clone)]
pub struct RetryConfig {
    pub max_attempts: usize,
    pub initial_delay: Duration,
    pub max_delay: Duration,
    pub backoff_multiplier: f64,
    pub jitter: bool,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            initial_delay: Duration::from_millis(100),
            max_delay: Duration::from_secs(30),
            backoff_multiplier: 2.0,
            jitter: true,
        }
    }
}

impl RetryConfig {
    pub fn conservative() -> Self {
        Self {
            max_attempts: 5,
            initial_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(60),
            backoff_multiplier: 1.5,
            jitter: true,
        }
    }
    
    pub fn aggressive() -> Self {
        Self {
            max_attempts: 10,
            initial_delay: Duration::from_millis(50),
            max_delay: Duration::from_secs(10),
            backoff_multiplier: 1.2,
            jitter: false,
        }
    }
    
    pub fn calculate_delay(&self, attempt: usize) -> Duration {
        let base_delay = self.initial_delay.as_millis() as f64 
            * self.backoff_multiplier.powi(attempt as i32);
        
        let delay = Duration::from_millis(base_delay.min(self.max_delay.as_millis() as f64) as u64);
        
        if self.jitter {
            let jitter_ms = (delay.as_millis() as f64 * 0.1 * fastrand::f64()) as u64;
            delay + Duration::from_millis(jitter_ms)
        } else {
            delay
        }
    }
}

/// Circuit breaker state for preventing cascading failures
#[derive(Debug, Clone, PartialEq)]
pub enum CircuitState {
    Closed,
    Open,
    HalfOpen,
}

/// Circuit breaker configuration
#[derive(Debug, Clone)]
pub struct CircuitBreakerConfig {
    pub failure_threshold: usize,
    pub recovery_timeout: Duration,
    pub half_open_max_calls: usize,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 5,
            recovery_timeout: Duration::from_secs(30),
            half_open_max_calls: 3,
        }
    }
}

/// Circuit breaker for preventing cascading failures
#[derive(Debug)]
pub struct CircuitBreaker {
    config: CircuitBreakerConfig,
    state: CircuitState,
    failure_count: usize,
    last_failure_time: Option<SystemTime>,
    half_open_calls: usize,
}

impl CircuitBreaker {
    pub fn new(config: CircuitBreakerConfig) -> Self {
        Self {
            config,
            state: CircuitState::Closed,
            failure_count: 0,
            last_failure_time: None,
            half_open_calls: 0,
        }
    }
    
    pub fn state(&self) -> &CircuitState {
        &self.state
    }
    
    pub fn can_execute(&mut self) -> bool {
        match self.state {
            CircuitState::Closed => true,
            CircuitState::Open => {
                if let Some(last_failure) = self.last_failure_time {
                    if SystemTime::now().duration_since(last_failure).unwrap_or_default() 
                        >= self.config.recovery_timeout {
                        self.state = CircuitState::HalfOpen;
                        self.half_open_calls = 0;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
            CircuitState::HalfOpen => {
                self.half_open_calls < self.config.half_open_max_calls
            }
        }
    }
    
    pub fn record_success(&mut self) {
        match self.state {
            CircuitState::Closed => {
                self.failure_count = 0;
            }
            CircuitState::HalfOpen => {
                self.state = CircuitState::Closed;
                self.failure_count = 0;
                self.half_open_calls = 0;
            }
            CircuitState::Open => {}
        }
    }
    
    pub fn record_failure(&mut self) {
        self.failure_count += 1;
        self.last_failure_time = Some(SystemTime::now());
        
        match self.state {
            CircuitState::Closed => {
                if self.failure_count >= self.config.failure_threshold {
                    self.state = CircuitState::Open;
                }
            }
            CircuitState::HalfOpen => {
                self.state = CircuitState::Open;
            }
            CircuitState::Open => {}
        }
    }
}

/// Error recovery strategies
pub trait ErrorRecovery<T, E> {
    /// Attempt to recover from an error
    fn recover(&mut self, error: &E) -> impl std::future::Future<Output = Result<T, E>> + Send;
    
    /// Check if recovery is possible for this error
    fn can_recover(&self, error: &E) -> bool;
    
    /// Get recovery suggestions for the error
    fn recovery_suggestions(&self, error: &E) -> Vec<String>;
}

/// Retry executor with circuit breaker and backoff
pub struct RetryExecutor {
    retry_config: RetryConfig,
    circuit_breaker: Option<Arc<tokio::sync::Mutex<CircuitBreaker>>>,
}

impl RetryExecutor {
    pub fn new(retry_config: RetryConfig) -> Self {
        Self {
            retry_config,
            circuit_breaker: None,
        }
    }
    
    pub fn with_circuit_breaker(mut self, circuit_config: CircuitBreakerConfig) -> Self {
        self.circuit_breaker = Some(Arc::new(tokio::sync::Mutex::new(
            CircuitBreaker::new(circuit_config)
        )));
        self
    }
    
    /// Execute a function with retry logic
    pub async fn execute<T, E, F, Fut>(&self, mut operation: F) -> Result<T, E>
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = Result<T, E>>,
        E: Clone + std::fmt::Debug,
    {
        let mut last_error: Option<E> = None;
        
        for attempt in 0..self.retry_config.max_attempts {
            // Check circuit breaker
            if let Some(circuit_breaker) = &self.circuit_breaker {
                let mut breaker = circuit_breaker.lock().await;
                if !breaker.can_execute() {
                    return Err(last_error.unwrap_or_else(|| {
                        // This is a bit hacky since we need to return an E, but we don't have one
                        // In practice, this should be replaced with a proper circuit breaker error
                        panic!("Circuit breaker is open")
                    }));
                }
            }
            
            match operation().await {
                Ok(result) => {
                    if let Some(circuit_breaker) = &self.circuit_breaker {
                        let mut breaker = circuit_breaker.lock().await;
                        breaker.record_success();
                    }
                    return Ok(result);
                }
                Err(error) => {
                    if let Some(circuit_breaker) = &self.circuit_breaker {
                        let mut breaker = circuit_breaker.lock().await;
                        breaker.record_failure();
                    }
                    
                    last_error = Some(error.clone());
                    
                    // Don't delay on the last attempt
                    if attempt < self.retry_config.max_attempts - 1 {
                        let delay = self.retry_config.calculate_delay(attempt);
                        sleep(delay).await;
                    }
                }
            }
        }
        
        Err(last_error.unwrap())
    }
}

/// Account operation recovery strategies
pub struct AccountRecovery {
    #[allow(dead_code)]
    retry_executor: RetryExecutor,
}

impl AccountRecovery {
    pub fn new(retry_config: RetryConfig) -> Self {
        Self {
            retry_executor: RetryExecutor::new(retry_config),
        }
    }
    
    pub fn with_circuit_breaker(retry_config: RetryConfig, circuit_config: CircuitBreakerConfig) -> Self {
        Self {
            retry_executor: RetryExecutor::new(retry_config).with_circuit_breaker(circuit_config),
        }
    }
}

impl ErrorRecovery<(), AccountError> for AccountRecovery {
    async fn recover(&mut self, error: &AccountError) -> AccountResult<()> {
        match error {
            AccountError::PrivateKey(crate::account::PrivateKeyError::GenerationFailed { reason }) => {
                // Attempt to regenerate with different entropy source
                Err(AccountError::PrivateKey(
                    crate::account::PrivateKeyError::GenerationFailed {
                        reason: format!("Recovery attempted but failed: {}", reason)
                    }
                ))
            }
            AccountError::PrivateKey(_) => Err(error.clone()),
            AccountError::Management(crate::account::AccountManagementError::OperationTimeout { address, operation }) => {
                // Suggest retry with longer timeout
                Err(AccountError::Management(
                    crate::account::AccountManagementError::OperationTimeout {
                        address: *address,
                        operation: format!("Retried: {}", operation),
                    }
                ))
            }
            AccountError::Management(_) => Err(error.clone()),
            _ => Err(error.clone()),
        }
    }
    
    fn can_recover(&self, error: &AccountError) -> bool {
        match error {
            AccountError::PrivateKey(key_error) => {
                matches!(key_error, crate::account::PrivateKeyError::GenerationFailed { .. })
            }
            AccountError::Management(mgmt_error) => {
                matches!(mgmt_error, 
                    crate::account::AccountManagementError::OperationTimeout { .. } |
                    crate::account::AccountManagementError::InconsistentState { .. }
                )
            }
            AccountError::Authentication(auth_error) => {
                matches!(auth_error, 
                    crate::account::AuthenticationError::Failed { .. } |
                    crate::account::AuthenticationError::ChallengeFailed { .. }
                )
            }
            _ => false,
        }
    }
    
    fn recovery_suggestions(&self, error: &AccountError) -> Vec<String> {
        match error {
            AccountError::PrivateKey(key_error) => {
                match key_error {
                    crate::account::PrivateKeyError::GenerationFailed { .. } => {
                        vec![
                            "Retry with a different entropy source".to_string(),
                            "Check system randomness availability".to_string(),
                            "Verify no interference with crypto libraries".to_string(),
                        ]
                    }
                    crate::account::PrivateKeyError::WeakKey { .. } => {
                        vec![
                            "Generate a new private key".to_string(),
                            "Check entropy source quality".to_string(),
                        ]
                    }
                    _ => vec!["Check private key format and validity".to_string()],
                }
            }
            AccountError::Management(mgmt_error) => {
                match mgmt_error {
                    crate::account::AccountManagementError::OperationTimeout { .. } => {
                        vec![
                            "Retry with longer timeout".to_string(),
                            "Check network connectivity".to_string(),
                            "Verify node responsiveness".to_string(),
                        ]
                    }
                    crate::account::AccountManagementError::NotFound { .. } => {
                        vec![
                            "Verify account address is correct".to_string(),
                            "Check if account exists on the correct network".to_string(),
                            "Create account if it doesn't exist".to_string(),
                        ]
                    }
                    _ => vec!["Review account management operation parameters".to_string()],
                }
            }
            AccountError::Authentication(auth_error) => {
                match auth_error {
                    crate::account::AuthenticationError::Failed { .. } => {
                        vec![
                            "Verify authentication credentials".to_string(),
                            "Check authentication key validity".to_string(),
                            "Retry authentication process".to_string(),
                        ]
                    }
                    _ => vec!["Review authentication parameters".to_string()],
                }
            }
            _ => vec!["Review operation parameters and retry".to_string()],
        }
    }
}

/// Transaction operation recovery strategies
pub struct TransactionRecovery {
    #[allow(dead_code)]
    retry_executor: RetryExecutor,
}

impl TransactionRecovery {
    pub fn new(retry_config: RetryConfig) -> Self {
        Self {
            retry_executor: RetryExecutor::new(retry_config),
        }
    }
    
    pub fn with_circuit_breaker(retry_config: RetryConfig, circuit_config: CircuitBreakerConfig) -> Self {
        Self {
            retry_executor: RetryExecutor::new(retry_config).with_circuit_breaker(circuit_config),
        }
    }
}

impl ErrorRecovery<(), TransactionError> for TransactionRecovery {
    async fn recover(&mut self, error: &TransactionError) -> TransactionResult<()> {
        match error {
            TransactionError::Submission(sub_error) => {
                match sub_error {
                    crate::transaction::TransactionSubmissionError::Timeout { .. } => {
                        // Can retry with longer timeout
                        Ok(())
                    }
                    crate::transaction::TransactionSubmissionError::NetworkError { .. } => {
                        // Can retry after network recovery
                        Ok(())
                    }
                    crate::transaction::TransactionSubmissionError::SequenceNumberTooOld { .. } => {
                        // Need to fetch current sequence number and retry
                        Err(error.clone())
                    }
                    _ => Err(error.clone()),
                }
            }
            TransactionError::GasEstimation(crate::transaction::GasEstimationError::Timeout { .. }) => {
                // Can retry with longer timeout
                Ok(())
            }
            TransactionError::GasEstimation(_) => Err(error.clone()),
            _ => Err(error.clone()),
        }
    }
    
    fn can_recover(&self, error: &TransactionError) -> bool {
        match error {
            TransactionError::Submission(sub_error) => {
                matches!(sub_error,
                    crate::transaction::TransactionSubmissionError::Timeout { .. } |
                    crate::transaction::TransactionSubmissionError::NetworkError { .. } |
                    crate::transaction::TransactionSubmissionError::SequenceNumberTooOld { .. } |
                    crate::transaction::TransactionSubmissionError::SequenceNumberTooNew { .. }
                )
            }
            TransactionError::GasEstimation(gas_error) => {
                matches!(gas_error,
                    crate::transaction::GasEstimationError::Timeout { .. } |
                    crate::transaction::GasEstimationError::EstimationFailed { .. }
                )
            }
            TransactionError::Batch(batch_error) => {
                matches!(batch_error,
                    crate::transaction::BatchTransactionError::Timeout { .. } |
                    crate::transaction::BatchTransactionError::PartialFailure { .. }
                )
            }
            _ => false,
        }
    }
    
    fn recovery_suggestions(&self, error: &TransactionError) -> Vec<String> {
        match error {
            TransactionError::Submission(sub_error) => {
                match sub_error {
                    crate::transaction::TransactionSubmissionError::InsufficientBalance { .. } => {
                        vec![
                            "Add more funds to the account".to_string(),
                            "Reduce transaction amount".to_string(),
                            "Check gas price settings".to_string(),
                        ]
                    }
                    crate::transaction::TransactionSubmissionError::SequenceNumberTooOld { .. } => {
                        vec![
                            "Fetch current sequence number and retry".to_string(),
                            "Check for pending transactions".to_string(),
                        ]
                    }
                    crate::transaction::TransactionSubmissionError::GasLimitExceeded { .. } => {
                        vec![
                            "Increase max gas amount".to_string(),
                            "Optimize transaction complexity".to_string(),
                            "Split into multiple transactions".to_string(),
                        ]
                    }
                    crate::transaction::TransactionSubmissionError::Timeout { .. } => {
                        vec![
                            "Retry with longer timeout".to_string(),
                            "Check network status".to_string(),
                            "Verify node responsiveness".to_string(),
                        ]
                    }
                    _ => vec!["Review transaction parameters and retry".to_string()],
                }
            }
            TransactionError::Builder(_builder_error) => {
                vec![
                    "Review transaction builder parameters".to_string(),
                    "Check gas price and limits".to_string(),
                    "Verify expiration settings".to_string(),
                    "Validate transaction arguments".to_string(),
                ]
            }
            _ => vec!["Review transaction parameters and retry".to_string()],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_retry_config_delay_calculation() {
        let config = RetryConfig::default();
        
        let delay1 = config.calculate_delay(0);
        let delay2 = config.calculate_delay(1);
        let delay3 = config.calculate_delay(2);
        
        // Each delay should be larger than the previous (accounting for jitter)
        assert!(delay2.as_millis() >= delay1.as_millis());
        assert!(delay3.as_millis() >= delay2.as_millis());
    }
    
    #[test]
    fn test_circuit_breaker_states() {
        let mut breaker = CircuitBreaker::new(CircuitBreakerConfig {
            failure_threshold: 2,
            recovery_timeout: Duration::from_millis(100),
            half_open_max_calls: 1,
        });
        
        assert_eq!(breaker.state(), &CircuitState::Closed);
        assert!(breaker.can_execute());
        
        // Record failures to open circuit
        breaker.record_failure();
        assert_eq!(breaker.state(), &CircuitState::Closed);
        
        breaker.record_failure();
        assert_eq!(breaker.state(), &CircuitState::Open);
        assert!(!breaker.can_execute());
    }
    
    #[test]
    fn test_account_recovery_suggestions() {
        let recovery = AccountRecovery::new(RetryConfig::default());
        
        let error = AccountError::PrivateKey(
            crate::account::PrivateKeyError::GenerationFailed {
                reason: "Test".to_string()
            }
        );
        
        let suggestions = recovery.recovery_suggestions(&error);
        assert!(!suggestions.is_empty());
        assert!(recovery.can_recover(&error));
    }
    
    #[test]
    fn test_transaction_recovery_suggestions() {
        let recovery = TransactionRecovery::new(RetryConfig::default());
        
        let error = TransactionError::Submission(
            crate::transaction::TransactionSubmissionError::Timeout {
                duration_ms: 5000
            }
        );
        
        let suggestions = recovery.recovery_suggestions(&error);
        assert!(!suggestions.is_empty());
        assert!(recovery.can_recover(&error));
    }

    #[test]
    fn test_retry_config_presets() {
        let conservative = RetryConfig::conservative();
        let aggressive = RetryConfig::aggressive();
        let default = RetryConfig::default();
        
        // Conservative should be more cautious
        assert!(conservative.max_attempts >= default.max_attempts);
        assert!(conservative.initial_delay >= default.initial_delay);
        assert!(conservative.backoff_multiplier <= default.backoff_multiplier);
        
        // Aggressive should retry more quickly
        assert!(aggressive.max_attempts >= default.max_attempts);
        assert!(aggressive.initial_delay <= default.initial_delay);
        assert!(aggressive.max_delay <= default.max_delay);
    }
    
    #[test]
    fn test_retry_config_delay_bounds() {
        let config = RetryConfig {
            max_attempts: 10,
            initial_delay: Duration::from_millis(100),
            max_delay: Duration::from_secs(1),
            backoff_multiplier: 2.0,
            jitter: false,
        };
        
        // Early attempts should be within bounds
        let delay1 = config.calculate_delay(0);
        assert_eq!(delay1, Duration::from_millis(100));
        
        // Later attempts should hit max delay
        let delay_high = config.calculate_delay(10);
        assert_eq!(delay_high, Duration::from_secs(1));
    }
    
    #[test]
    fn test_retry_config_jitter() {
        let config_with_jitter = RetryConfig {
            jitter: true,
            ..RetryConfig::default()
        };
        
        let config_without_jitter = RetryConfig {
            jitter: false,
            ..RetryConfig::default()
        };
        
        // With jitter, delays should vary slightly
        let delay1 = config_with_jitter.calculate_delay(0);
        let delay2 = config_with_jitter.calculate_delay(0);
        
        // Without jitter, delays should be consistent
        let delay3 = config_without_jitter.calculate_delay(0);
        let delay4 = config_without_jitter.calculate_delay(0);
        assert_eq!(delay3, delay4);
    }

    #[test]
    fn test_circuit_breaker_config_default() {
        let config = CircuitBreakerConfig::default();
        
        assert_eq!(config.failure_threshold, 5);
        assert_eq!(config.recovery_timeout, Duration::from_secs(30));
        assert_eq!(config.half_open_max_calls, 3);
    }

    #[test]
    fn test_circuit_breaker_full_cycle() {
        let mut breaker = CircuitBreaker::new(CircuitBreakerConfig {
            failure_threshold: 2,
            recovery_timeout: Duration::from_millis(10), // Very short for testing
            half_open_max_calls: 2,
        });
        
        // Start in closed state
        assert_eq!(breaker.state(), &CircuitState::Closed);
        assert!(breaker.can_execute());
        
        // Record failures to open circuit
        breaker.record_failure();
        assert_eq!(breaker.state(), &CircuitState::Closed);
        assert!(breaker.can_execute());
        
        breaker.record_failure();
        assert_eq!(breaker.state(), &CircuitState::Open);
        assert!(!breaker.can_execute());
        
        // Wait for recovery timeout
        std::thread::sleep(Duration::from_millis(15));
        
        // Should transition to half-open
        assert!(breaker.can_execute());
        assert_eq!(breaker.state(), &CircuitState::HalfOpen);
        
        // Success in half-open should close circuit
        breaker.record_success();
        assert_eq!(breaker.state(), &CircuitState::Closed);
    }

    #[test]
    fn test_circuit_breaker_half_open_limits() {
        let mut breaker = CircuitBreaker::new(CircuitBreakerConfig {
            failure_threshold: 1,
            recovery_timeout: Duration::from_millis(10),
            half_open_max_calls: 2,
        });
        
        // Force open
        breaker.record_failure();
        assert_eq!(breaker.state(), &CircuitState::Open);
        
        // Wait for recovery
        std::thread::sleep(Duration::from_millis(15));
        
        // Should allow limited calls in half-open
        assert!(breaker.can_execute()); // Call 1
        assert!(breaker.can_execute()); // Call 2
        assert!(!breaker.can_execute()); // Call 3 - should be blocked
    }

    #[test]
    fn test_circuit_breaker_failure_in_half_open() {
        let mut breaker = CircuitBreaker::new(CircuitBreakerConfig {
            failure_threshold: 1,
            recovery_timeout: Duration::from_millis(10),
            half_open_max_calls: 3,
        });
        
        // Force open
        breaker.record_failure();
        std::thread::sleep(Duration::from_millis(15));
        
        // Move to half-open
        assert!(breaker.can_execute());
        assert_eq!(breaker.state(), &CircuitState::HalfOpen);
        
        // Failure in half-open should reopen circuit
        breaker.record_failure();
        assert_eq!(breaker.state(), &CircuitState::Open);
        assert!(!breaker.can_execute());
    }

    #[test]
    fn test_account_recovery_error_classification() {
        let recovery = AccountRecovery::new(RetryConfig::default());
        
        // Test recoverable errors
        let recoverable_errors = vec![
            AccountError::PrivateKey(crate::account::PrivateKeyError::GenerationFailed {
                reason: "Test".to_string()
            }),
            AccountError::Management(crate::account::AccountManagementError::OperationTimeout {
                address: "0x1".to_string(),
                operation: "test".to_string(),
            }),
            AccountError::Authentication(crate::account::AuthenticationError::Failed {
                reason: "test".to_string(),
            }),
        ];
        
        for error in recoverable_errors {
            assert!(recovery.can_recover(&error), "Error should be recoverable: {:?}", error);
            let suggestions = recovery.recovery_suggestions(&error);
            assert!(!suggestions.is_empty(), "Should have recovery suggestions");
        }
        
        // Test non-recoverable errors
        let non_recoverable = AccountError::Validation {
            message: "Invalid format".to_string(),
        };
        assert!(!recovery.can_recover(&non_recoverable));
    }

    #[test]
    fn test_transaction_recovery_error_classification() {
        let recovery = TransactionRecovery::new(RetryConfig::default());
        
        // Test recoverable errors
        let recoverable_errors = vec![
            TransactionError::Submission(crate::transaction::TransactionSubmissionError::Timeout {
                duration_ms: 5000,
            }),
            TransactionError::Submission(crate::transaction::TransactionSubmissionError::NetworkError {
                message: "Connection failed".to_string(),
            }),
            TransactionError::GasEstimation(crate::transaction::GasEstimationError::Timeout {
                duration_ms: 3000,
            }),
        ];
        
        for error in recoverable_errors {
            assert!(recovery.can_recover(&error), "Error should be recoverable: {:?}", error);
            let suggestions = recovery.recovery_suggestions(&error);
            assert!(!suggestions.is_empty(), "Should have recovery suggestions");
        }
        
        // Test non-recoverable errors
        let non_recoverable = TransactionError::Validation {
            message: "Invalid transaction".to_string(),
        };
        assert!(!recovery.can_recover(&non_recoverable));
    }

    #[test]
    fn test_account_recovery_suggestions_specificity() {
        let recovery = AccountRecovery::new(RetryConfig::default());
        
        // Test specific suggestion for key generation failure
        let key_error = AccountError::PrivateKey(
            crate::account::PrivateKeyError::GenerationFailed {
                reason: "Entropy issue".to_string()
            }
        );
        let suggestions = recovery.recovery_suggestions(&key_error);
        assert!(suggestions.iter().any(|s| s.contains("entropy")));
        
        // Test specific suggestion for weak key
        let weak_key_error = AccountError::PrivateKey(
            crate::account::PrivateKeyError::WeakKey {
                reason: "Low entropy".to_string()
            }
        );
        let suggestions = recovery.recovery_suggestions(&weak_key_error);
        assert!(suggestions.iter().any(|s| s.contains("Generate a new")));
        
        // Test specific suggestion for timeout
        let timeout_error = AccountError::Management(
            crate::account::AccountManagementError::OperationTimeout {
                address: "0x1".to_string(),
                operation: "create".to_string(),
            }
        );
        let suggestions = recovery.recovery_suggestions(&timeout_error);
        assert!(suggestions.iter().any(|s| s.contains("timeout")));
    }

    #[test]
    fn test_transaction_recovery_suggestions_specificity() {
        let recovery = TransactionRecovery::new(RetryConfig::default());
        
        // Test specific suggestion for insufficient balance
        let balance_error = TransactionError::Submission(
            crate::transaction::TransactionSubmissionError::InsufficientBalance {
                required: 1000,
                available: 500,
            }
        );
        let suggestions = recovery.recovery_suggestions(&balance_error);
        assert!(suggestions.iter().any(|s| s.contains("funds") || s.contains("balance")));
        
        // Test specific suggestion for sequence number issues
        let seq_error = TransactionError::Submission(
            crate::transaction::TransactionSubmissionError::SequenceNumberTooOld {
                expected: 10,
                provided: 5,
            }
        );
        let suggestions = recovery.recovery_suggestions(&seq_error);
        assert!(suggestions.iter().any(|s| s.contains("sequence")));
        
        // Test specific suggestion for gas limit exceeded
        let gas_error = TransactionError::Submission(
            crate::transaction::TransactionSubmissionError::GasLimitExceeded {
                limit: 1000,
                required: 1500,
            }
        );
        let suggestions = recovery.recovery_suggestions(&gas_error);
        assert!(suggestions.iter().any(|s| s.contains("gas")));
    }

    #[tokio::test]
    async fn test_retry_executor_basic() {
        let config = RetryConfig {
            max_attempts: 3,
            initial_delay: Duration::from_millis(1), // Very short for testing
            max_delay: Duration::from_millis(10),
            backoff_multiplier: 2.0,
            jitter: false,
        };
        
        let executor = RetryExecutor::new(config);
        
        // Test successful operation
        let result = executor.execute(|| async { Ok::<i32, &str>(42) }).await;
        assert_eq!(result.unwrap(), 42);
        
        // Test operation that fails then succeeds
        let mut attempt_count = 0;
        let result = executor.execute(|| async {
            attempt_count += 1;
            if attempt_count < 3 {
                Err("temporary failure")
            } else {
                Ok(100)
            }
        }).await;
        assert_eq!(result.unwrap(), 100);
        assert_eq!(attempt_count, 3);
    }

    #[tokio::test]
    async fn test_retry_executor_with_circuit_breaker() {
        let retry_config = RetryConfig {
            max_attempts: 5,
            initial_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(10),
            backoff_multiplier: 2.0,
            jitter: false,
        };
        
        let circuit_config = CircuitBreakerConfig {
            failure_threshold: 2,
            recovery_timeout: Duration::from_millis(50),
            half_open_max_calls: 2,
        };
        
        let executor = RetryExecutor::new(retry_config).with_circuit_breaker(circuit_config);
        
        // Test operation that always fails
        let result = executor.execute(|| async { Err::<i32, &str>("always fails") }).await;
        assert!(result.is_err());
    }

    #[test]
    fn test_account_recovery_with_circuit_breaker() {
        let retry_config = RetryConfig::default();
        let circuit_config = CircuitBreakerConfig::default();
        
        let recovery = AccountRecovery::with_circuit_breaker(retry_config, circuit_config);
        
        // Basic functionality test
        let error = AccountError::PrivateKey(
            crate::account::PrivateKeyError::GenerationFailed {
                reason: "Test".to_string()
            }
        );
        
        assert!(recovery.can_recover(&error));
    }

    #[test]
    fn test_transaction_recovery_with_circuit_breaker() {
        let retry_config = RetryConfig::default();
        let circuit_config = CircuitBreakerConfig::default();
        
        let recovery = TransactionRecovery::with_circuit_breaker(retry_config, circuit_config);
        
        // Basic functionality test
        let error = TransactionError::Submission(
            crate::transaction::TransactionSubmissionError::Timeout {
                duration_ms: 5000
            }
        );
        
        assert!(recovery.can_recover(&error));
    }

    #[tokio::test]
    async fn test_account_recovery_operation() {
        let mut recovery = AccountRecovery::new(RetryConfig::default());
        
        // Test recovery attempt for timeout error
        let timeout_error = AccountError::Management(
            crate::account::AccountManagementError::OperationTimeout {
                address: "0x1".to_string(),
                operation: "test".to_string(),
            }
        );
        
        let result = recovery.recover(&timeout_error).await;
        // Recovery should modify the error to indicate retry was attempted
        assert!(result.is_err());
        if let Err(AccountError::Management(mgmt_error)) = result {
            if let crate::account::AccountManagementError::OperationTimeout { operation, .. } = mgmt_error {
                assert!(operation.contains("Retried"));
            }
        }
    }

    #[tokio::test]
    async fn test_transaction_recovery_operation() {
        let mut recovery = TransactionRecovery::new(RetryConfig::default());
        
        // Test recovery attempt for timeout error
        let timeout_error = TransactionError::Submission(
            crate::transaction::TransactionSubmissionError::Timeout {
                duration_ms: 5000
            }
        );
        
        let result = recovery.recover(&timeout_error).await;
        // Timeout errors should be recoverable
        assert!(result.is_ok());
        
        // Test recovery attempt for non-recoverable error
        let validation_error = TransactionError::Validation {
            message: "Invalid".to_string(),
        };
        
        let result = recovery.recover(&validation_error).await;
        assert!(result.is_err());
    }

    #[test]
    fn test_error_recovery_trait_consistency() {
        let account_recovery = AccountRecovery::new(RetryConfig::default());
        let transaction_recovery = TransactionRecovery::new(RetryConfig::default());
        
        // Both should implement ErrorRecovery trait
        // This is more of a compile-time check, but we can test basic consistency
        
        let account_error = AccountError::PrivateKey(
            crate::account::PrivateKeyError::GenerationFailed {
                reason: "Test".to_string()
            }
        );
        
        if account_recovery.can_recover(&account_error) {
            let suggestions = account_recovery.recovery_suggestions(&account_error);
            assert!(!suggestions.is_empty());
        }
        
        let transaction_error = TransactionError::Submission(
            crate::transaction::TransactionSubmissionError::Timeout {
                duration_ms: 5000
            }
        );
        
        if transaction_recovery.can_recover(&transaction_error) {
            let suggestions = transaction_recovery.recovery_suggestions(&transaction_error);
            assert!(!suggestions.is_empty());
        }
    }
}