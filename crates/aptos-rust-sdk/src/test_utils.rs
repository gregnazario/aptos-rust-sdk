//! Test utilities and mock infrastructure for reliable testing
//!
//! This module provides comprehensive testing utilities, mocks, and helpers
//! to enable reliable testing without requiring live network connections.
//! It includes mock clients, test data generators, and assertion helpers.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aptos_rust_sdk_types::api_types::{
    address::AccountAddress,
    chain_id::ChainId,
    module_id::ModuleId,
    transaction::{EntryFunction, SignedTransaction, TransactionPayload},
    transaction_authenticator::TransactionAuthenticator,
};

use crate::account::{Account, AccountError, AccountResult};
use crate::transaction::{TransactionError, TransactionResult};
use aptos_rust_sdk_types::AptosResult;
use std::str::FromStr;

/// Mock configuration for controlling test behavior
#[derive(Debug, Clone)]
pub struct MockConfig {
    /// Whether operations should succeed or fail
    pub should_succeed: bool,
    /// Simulated network delay
    pub network_delay: Duration,
    /// Whether to simulate timeouts
    pub simulate_timeout: bool,
    /// Custom error message for failures
    pub error_message: Option<String>,
}

impl Default for MockConfig {
    fn default() -> Self {
        Self {
            should_succeed: true,
            network_delay: Duration::from_millis(10),
            simulate_timeout: false,
            error_message: None,
        }
    }
}

/// Mock state tracking for test scenarios
#[derive(Debug, Default)]
pub struct MockState {
    /// Number of calls made to various operations
    pub call_counts: HashMap<String, usize>,
    /// Stored responses for operations
    pub responses: HashMap<String, String>,
    /// Account sequence numbers
    pub sequence_numbers: HashMap<String, u64>,
    /// Account balances
    pub balances: HashMap<String, u64>,
}

impl MockState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn increment_call_count(&mut self, operation: &str) {
        *self.call_counts.entry(operation.to_string()).or_insert(0) += 1;
    }

    pub fn get_call_count(&self, operation: &str) -> usize {
        self.call_counts.get(operation).copied().unwrap_or(0)
    }

    pub fn set_response(&mut self, operation: &str, response: &str) {
        self.responses
            .insert(operation.to_string(), response.to_string());
    }

    pub fn get_response(&self, operation: &str) -> Option<&String> {
        self.responses.get(operation)
    }

    pub fn set_sequence_number(&mut self, address: &str, seq: u64) {
        self.sequence_numbers.insert(address.to_string(), seq);
    }

    pub fn get_sequence_number(&self, address: &str) -> u64 {
        self.sequence_numbers.get(address).copied().unwrap_or(0)
    }

    pub fn increment_sequence_number(&mut self, address: &str) {
        let current = self.get_sequence_number(address);
        self.set_sequence_number(address, current + 1);
    }

    pub fn set_balance(&mut self, address: &str, balance: u64) {
        self.balances.insert(address.to_string(), balance);
    }

    pub fn get_balance(&self, address: &str) -> u64 {
        self.balances.get(address).copied().unwrap_or(0)
    }
}

/// Mock Aptos client for testing
pub struct MockAptosClient {
    config: MockConfig,
    state: Arc<Mutex<MockState>>,
}

impl MockAptosClient {
    pub fn new(config: MockConfig) -> Self {
        Self {
            config,
            state: Arc::new(Mutex::new(MockState::new())),
        }
    }

    pub fn with_success() -> Self {
        Self::new(MockConfig {
            should_succeed: true,
            ..Default::default()
        })
    }

    pub fn with_failure(error_message: &str) -> Self {
        Self::new(MockConfig {
            should_succeed: false,
            error_message: Some(error_message.to_string()),
            ..Default::default()
        })
    }

    pub fn with_timeout() -> Self {
        Self::new(MockConfig {
            simulate_timeout: true,
            ..Default::default()
        })
    }

    pub fn get_state(&self) -> Arc<Mutex<MockState>> {
        self.state.clone()
    }

    /// Simulate network delay
    async fn simulate_delay(&self) {
        if self.config.network_delay > Duration::ZERO {
            tokio::time::sleep(self.config.network_delay).await;
        }
    }

    /// Check if operation should timeout
    fn should_timeout(&self) -> bool {
        self.config.simulate_timeout
    }

    /// Generate mock error
    fn mock_error(&self, operation: &str) -> TransactionError {
        let message = self
            .config
            .error_message
            .clone()
            .unwrap_or_else(|| format!("Mock error for {}", operation));

        TransactionError::Processing { message }
    }

    /// Mock transaction submission
    pub async fn submit_transaction(
        &self,
        _transaction: SignedTransaction,
    ) -> TransactionResult<String> {
        self.simulate_delay().await;

        let mut state = self.state.lock().unwrap();
        state.increment_call_count("submit_transaction");

        if self.should_timeout() {
            return Err(TransactionError::Submission(
                crate::transaction::TransactionSubmissionError::Timeout { duration_ms: 5000 },
            ));
        }

        if !self.config.should_succeed {
            return Err(self.mock_error("submit_transaction"));
        }

        Ok("0xmock_transaction_hash".to_string())
    }

    /// Mock account balance retrieval
    pub async fn get_account_balance(&self, address: &str) -> AccountResult<u64> {
        self.simulate_delay().await;

        let mut state = self.state.lock().unwrap();
        state.increment_call_count("get_account_balance");

        if self.should_timeout() {
            return Err(AccountError::Management(
                crate::account::AccountManagementError::OperationTimeout {
                    address: AccountAddress::from_str(address).unwrap_or(AccountAddress::ZERO),
                    operation: "get_balance".to_string(),
                },
            ));
        }

        if !self.config.should_succeed {
            return Err(AccountError::Validation {
                message: "Mock balance error".to_string(),
            });
        }

        Ok(state.get_balance(address))
    }

    /// Mock sequence number retrieval
    pub async fn get_sequence_number(&self, address: &str) -> AccountResult<u64> {
        self.simulate_delay().await;

        let mut state = self.state.lock().unwrap();
        state.increment_call_count("get_sequence_number");

        if !self.config.should_succeed {
            return Err(AccountError::Management(
                crate::account::AccountManagementError::NotFound {
                    address: AccountAddress::from_str(address).unwrap(),
                },
            ));
        }

        Ok(state.get_sequence_number(address))
    }
}

/// Test data generators
pub struct TestDataGenerator;

impl TestDataGenerator {
    /// Generate a test account address
    pub fn test_address(index: u8) -> AccountAddress {
        let mut bytes = [0u8; 32];
        bytes[31] = index;
        AccountAddress::new(bytes)
    }

    /// Generate a test private key
    pub fn test_private_key(seed: u8) -> Vec<u8> {
        let mut key = vec![seed; 32];
        // Ensure it's not all zeros or all ones
        if seed == 0 {
            key[0] = 1;
        }
        if seed == 255 {
            key[0] = 254;
        }
        key
    }

    /// Generate a test public key
    pub fn test_public_key(seed: u8) -> Vec<u8> {
        let mut key = vec![seed; 32];
        key[0] = key[0].wrapping_add(100); // Make it different from private key
        key
    }

    /// Generate a test signature
    pub fn test_signature(seed: u8) -> Vec<u8> {
        vec![seed; 64]
    }

    /// Create a test transaction
    pub fn test_transaction(sender: AccountAddress, sequence_number: u64) -> SignedTransaction {
        let payload = TransactionPayload::EntryFunction(EntryFunction::new(
            ModuleId::new(AccountAddress::ONE, "test_module".to_string()),
            "test_function".to_string(),
            vec![],
            vec![vec![1, 2, 3]],
        ));

        let raw_txn = aptos_rust_sdk_types::api_types::transaction::RawTransaction::new(
            sender,
            sequence_number,
            payload,
            1000,
            100,
            1700000000, // Fixed timestamp for testing
            ChainId::Testnet,
        );

        SignedTransaction::new(
            raw_txn,
            TransactionAuthenticator::single_sender(
                aptos_rust_sdk_types::api_types::transaction_authenticator::AccountAuthenticator::no_authenticator()
            ),
        )
    }
}

/// Mock account implementation for testing
pub struct MockAccount {
    address: AccountAddress,
    private_key: Vec<u8>,
    public_key: Vec<u8>,
}

impl MockAccount {
    pub fn new(seed: u8) -> Self {
        Self {
            address: TestDataGenerator::test_address(seed),
            private_key: TestDataGenerator::test_private_key(seed),
            public_key: TestDataGenerator::test_public_key(seed),
        }
    }
}

impl Account for MockAccount {
    fn address(&self) -> AccountAddress {
        self.address
    }

    fn auth_key(
        &self,
    ) -> aptos_rust_sdk_types::api_types::transaction_authenticator::AuthenticationKey {
        // Create a mock auth key
        aptos_rust_sdk_types::api_types::transaction_authenticator::AuthenticationKey::new(
            [0u8; 32],
        )
    }

    fn sign_message(&self, _message: &[u8]) -> AptosResult<Vec<u8>> {
        Ok(TestDataGenerator::test_signature(self.private_key[0]))
    }

    fn verify_signature(&self, _message: &[u8], signature: &[u8]) -> AptosResult<bool> {
        let expected = TestDataGenerator::test_signature(self.private_key[0]);
        Ok(signature == expected)
    }
}

/// Test assertion helpers
pub struct TestAssertions;

impl TestAssertions {
    /// Assert that a result is successful
    pub fn assert_success<T, E: std::fmt::Debug>(result: &Result<T, E>) {
        if let Err(error) = result {
            panic!("Expected success but got error: {:?}", error);
        }
    }

    /// Assert that a result is an error
    pub fn assert_error<T: std::fmt::Debug, E>(result: &Result<T, E>) {
        if let Ok(value) = result {
            panic!("Expected error but got success: {:?}", value);
        }
    }

    /// Assert that a result is a specific error type
    pub fn assert_error_contains<T, E: std::fmt::Debug>(result: &Result<T, E>, error_text: &str) {
        match result {
            Err(error) => {
                let error_string = format!("{:?}", error);
                assert!(
                    error_string.contains(error_text),
                    "Error '{}' does not contain expected text '{}'",
                    error_string,
                    error_text
                );
            }
            Ok(_) => panic!("Expected error containing '{}' but got success", error_text),
        }
    }

    /// Assert call count for mock operations
    pub fn assert_call_count(state: &MockState, operation: &str, expected_count: usize) {
        let actual_count = state.get_call_count(operation);
        assert_eq!(
            actual_count, expected_count,
            "Expected {} calls to '{}' but got {}",
            expected_count, operation, actual_count
        );
    }

    /// Assert that an operation was called at least once
    pub fn assert_called(state: &MockState, operation: &str) {
        let count = state.get_call_count(operation);
        assert!(
            count > 0,
            "Expected '{}' to be called but it wasn't",
            operation
        );
    }

    /// Assert that an operation was not called
    pub fn assert_not_called(state: &MockState, operation: &str) {
        let count = state.get_call_count(operation);
        assert_eq!(
            count, 0,
            "Expected '{}' not to be called but it was called {} times",
            operation, count
        );
    }
}

/// Integration test helpers
pub struct IntegrationTestHelpers;

impl IntegrationTestHelpers {
    /// Setup a test environment with mock client
    pub fn setup_test_env() -> (MockAptosClient, MockAccount) {
        let client = MockAptosClient::with_success();
        let account = MockAccount::new(1);

        // Setup initial state
        {
            let mut state = client.state.lock().unwrap();
            state.set_balance(&account.address().to_string(), 1_000_000_000); // 1 APT
            state.set_sequence_number(&account.address().to_string(), 0);
        }

        (client, account)
    }

    /// Setup a test environment that simulates failures
    pub fn setup_failing_test_env(error_message: &str) -> (MockAptosClient, MockAccount) {
        let client = MockAptosClient::with_failure(error_message);
        let account = MockAccount::new(2);
        (client, account)
    }

    /// Setup a test environment that simulates timeouts
    pub fn setup_timeout_test_env() -> (MockAptosClient, MockAccount) {
        let client = MockAptosClient::with_timeout();
        let account = MockAccount::new(3);
        (client, account)
    }

    /// Create multiple test accounts
    pub fn create_test_accounts(count: u8) -> Vec<MockAccount> {
        (1..=count).map(|i| MockAccount::new(i)).collect()
    }

    /// Create a batch of test transactions
    pub fn create_test_transactions(accounts: &[MockAccount]) -> Vec<SignedTransaction> {
        accounts
            .iter()
            .enumerate()
            .map(|(i, account)| TestDataGenerator::test_transaction(account.address(), i as u64))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mock_state() {
        let mut state = MockState::new();

        // Test call counting
        assert_eq!(state.get_call_count("test_op"), 0);
        state.increment_call_count("test_op");
        assert_eq!(state.get_call_count("test_op"), 1);

        // Test response storage
        state.set_response("test_op", "test_response");
        assert_eq!(
            state.get_response("test_op"),
            Some(&"test_response".to_string())
        );

        // Test sequence numbers
        state.set_sequence_number("0x1", 5);
        assert_eq!(state.get_sequence_number("0x1"), 5);
        state.increment_sequence_number("0x1");
        assert_eq!(state.get_sequence_number("0x1"), 6);

        // Test balances
        state.set_balance("0x1", 1000);
        assert_eq!(state.get_balance("0x1"), 1000);
    }

    #[test]
    fn test_test_data_generator() {
        // Test address generation
        let addr1 = TestDataGenerator::test_address(1);
        let addr2 = TestDataGenerator::test_address(2);
        assert_ne!(addr1, addr2);

        // Test key generation
        let private_key = TestDataGenerator::test_private_key(1);
        assert_eq!(private_key.len(), 32);
        assert_ne!(private_key, vec![0u8; 32]); // Should not be all zeros

        let public_key = TestDataGenerator::test_public_key(1);
        assert_eq!(public_key.len(), 32);
        assert_ne!(public_key, private_key); // Should be different from private key

        // Test signature generation
        let signature = TestDataGenerator::test_signature(1);
        assert_eq!(signature.len(), 64);
    }

    #[test]
    fn test_mock_account() {
        let account = MockAccount::new(1);

        // Test account properties
        let address = account.address();
        let auth_key = account.auth_key();
        assert_eq!(auth_key.account_address(), address);

        // Test signing and verification
        let message = b"test message";
        let signature = account.sign_message(message).unwrap();
        let is_valid = account.verify_signature(message, &signature).unwrap();
        assert!(is_valid);

        // Test verification with wrong signature
        let wrong_signature = vec![0u8; 64];
        let is_valid = account.verify_signature(message, &wrong_signature).unwrap();
        assert!(!is_valid);
    }

    #[tokio::test]
    async fn test_mock_client_success() {
        let client = MockAptosClient::with_success();
        let account = MockAccount::new(1);
        let transaction = TestDataGenerator::test_transaction(account.address(), 0);

        // Test successful operations
        let result = client.submit_transaction(transaction).await;
        TestAssertions::assert_success(&result);
        assert_eq!(result.unwrap(), "0xmock_transaction_hash");

        let balance_result = client
            .get_account_balance(&account.address().to_string())
            .await;
        TestAssertions::assert_success(&balance_result);
    }

    #[tokio::test]
    async fn test_mock_client_failure() {
        let client = MockAptosClient::with_failure("Test error");
        let account = MockAccount::new(1);
        let transaction = TestDataGenerator::test_transaction(account.address(), 0);

        // Test failed operations
        let result = client.submit_transaction(transaction).await;
        TestAssertions::assert_error(&result);
        TestAssertions::assert_error_contains(&result, "Test error");
    }

    #[tokio::test]
    async fn test_mock_client_timeout() {
        let client = MockAptosClient::with_timeout();
        let account = MockAccount::new(1);

        // Test timeout simulation
        let balance_result = client
            .get_account_balance(&account.address().to_string())
            .await;
        TestAssertions::assert_error(&balance_result);
        TestAssertions::assert_error_contains(&balance_result, "timeout");
    }

    #[test]
    fn test_integration_helpers() {
        let (client, account) = IntegrationTestHelpers::setup_test_env();

        // Verify initial setup
        let state = client.get_state();
        let state_guard = state.lock().unwrap();
        assert_eq!(
            state_guard.get_balance(&account.address().to_string()),
            1_000_000_000
        );
        assert_eq!(
            state_guard.get_sequence_number(&account.address().to_string()),
            0
        );

        // Test account creation
        let accounts = IntegrationTestHelpers::create_test_accounts(3);
        assert_eq!(accounts.len(), 3);

        // Test transaction creation
        let transactions = IntegrationTestHelpers::create_test_transactions(&accounts);
        assert_eq!(transactions.len(), 3);
    }

    #[tokio::test]
    async fn test_call_tracking() {
        let client = MockAptosClient::with_success();
        let account = MockAccount::new(1);

        // Make some calls
        let _ = client
            .get_account_balance(&account.address().to_string())
            .await;
        let _ = client
            .get_sequence_number(&account.address().to_string())
            .await;
        let _ = client
            .get_account_balance(&account.address().to_string())
            .await;

        // Check call counts
        let state = client.get_state();
        let state_guard = state.lock().unwrap();
        TestAssertions::assert_call_count(&state_guard, "get_account_balance", 2);
        TestAssertions::assert_call_count(&state_guard, "get_sequence_number", 1);
        TestAssertions::assert_called(&state_guard, "get_account_balance");
        TestAssertions::assert_not_called(&state_guard, "submit_transaction");
    }
}
