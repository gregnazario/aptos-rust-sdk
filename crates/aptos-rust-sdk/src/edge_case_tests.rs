//! Edge case and stress tests for the Aptos Rust SDK
//!
//! This module contains comprehensive edge case testing, stress tests,
//! and boundary condition validation to ensure the SDK handles unusual
//! scenarios gracefully.

#[cfg(test)]
mod tests {
    use futures::future;
    use crate::test_utils::*;
    use crate::validation::*;
    use crate::error_recovery::*;
    use aptos_rust_sdk_types::api_types::{
        address::AccountAddress,
        batch::*,
        account_data::*,
    };
    use std::time::Duration;
    use std::str::FromStr;

    #[test]
    fn test_address_edge_cases() {
        // Test minimum valid address
        let min_addr = "0x1";
        assert!(AddressValidator::validate_address_string(min_addr).is_valid);
        
        // Test maximum valid address (64 hex chars)
        let max_addr = format!("0x{}", "f".repeat(64));
        assert!(AddressValidator::validate_address_string(&max_addr).is_valid);
        
        // Test just over maximum
        let too_long = format!("0x{}", "f".repeat(65));
        assert!(!AddressValidator::validate_address_string(&too_long).is_valid);
        
        // Test edge hex characters
        let edge_chars = vec!["0xa", "0xA", "0x9", "0xf", "0xF"];
        for addr in edge_chars {
            assert!(AddressValidator::validate_address_string(addr).is_valid);
        }
        
        // Test invalid edge characters
        let invalid_chars = vec!["0xg", "0xG", "0xz", "0xZ"];
        for addr in invalid_chars {
            assert!(!AddressValidator::validate_address_string(addr).is_valid);
        }
        
        // Test whitespace handling
        let whitespace_addrs = vec![" 0x1", "0x1 ", " 0x1 ", "0x 1", "0x1\n"];
        for addr in whitespace_addrs {
            assert!(!AddressValidator::validate_address_string(addr).is_valid);
        }
    }

    #[test]
    fn test_key_validation_edge_cases() {
        // Test boundary key sizes
        let key_sizes = vec![0, 1, 31, 32, 33, 63, 64, 65, 128, 256];
        for size in key_sizes {
            let key = vec![1u8; size];
            let result = KeyValidator::validate_ed25519_private_key(&key);
            
            if size == 32 {
                assert!(result.is_valid, "32-byte key should be valid");
            } else {
                assert!(!result.is_valid, "Size {} should be invalid", size);
            }
        }
        
        // Test pattern keys that could indicate low entropy
        let patterns = vec![
            vec![0xAA; 32], // Repeated bytes
            vec![0x55; 32], // Alternating pattern
            (0..32).map(|i| (i % 8) as u8).collect::<Vec<_>>(), // Short cycle
        ];
        
        for pattern in patterns {
            let result = KeyValidator::validate_private_key(&pattern);
            // These should generate warnings about entropy
            assert!(!result.warnings.is_empty() || !result.errors.is_empty());
        }
        
        // Test sequential keys
        let sequential_key: Vec<u8> = (0..32).map(|i| i as u8).collect();
        let result = KeyValidator::validate_private_key(&sequential_key);
        assert!(result.is_valid); // Sequential is actually okay for our validation
        
        // Test crypto-weak patterns
        let weak_patterns = vec![
            vec![0u8; 32], // All zeros
            vec![0xFF; 32], // All ones
        ];
        
        for pattern in weak_patterns {
            let result = KeyValidator::validate_ed25519_private_key(&pattern);
            assert!(!result.is_valid);
            assert!(result.errors.iter().any(|e| e.contains("zeros") || e.contains("ones")));
        }
    }

    #[test]
    fn test_gas_parameter_extremes() {
        // Test minimum boundaries
        let result = TransactionValidator::validate_gas_parameters(100, 1000);
        assert!(result.is_valid);
        
        let result = TransactionValidator::validate_gas_parameters(99, 1000);
        assert!(!result.is_valid);
        
        let result = TransactionValidator::validate_gas_parameters(100, 999);
        assert!(!result.is_valid);
        
        // Test maximum safe values
        let result = TransactionValidator::validate_gas_parameters(u64::MAX, u64::MAX);
        // Should generate warnings but not necessarily fail
        assert!(!result.warnings.is_empty());
        
        // Test overflow scenarios
        let result = TransactionValidator::validate_gas_parameters(1_000_000, 1_000_000);
        // Should warn about extremely high total cost
        assert!(result.warnings.iter().any(|w| w.contains("very high")));
        
        // Test edge cases around limits
        let edge_cases = vec![
            (99, 1000),     // Just below min gas price
            (100, 999),     // Just below min gas amount
            (101, 1000),    // Just above min gas price
            (100, 1001),    // Just above min gas amount
        ];
        
        for (gas_price, gas_amount) in edge_cases {
            let result = TransactionValidator::validate_gas_parameters(gas_price, gas_amount);
            if gas_price >= 100 && gas_amount >= 1000 {
                assert!(result.is_valid, "Should be valid: {} gas price, {} gas amount", gas_price, gas_amount);
            } else {
                assert!(!result.is_valid, "Should be invalid: {} gas price, {} gas amount", gas_price, gas_amount);
            }
        }
    }

    #[test]
    fn test_sequence_number_edge_cases() {
        // Test boundary values
        let boundary_cases = vec![
            (0, Some(0)),           // Minimum sequence
            (u64::MAX, None),       // Maximum sequence
            (u64::MAX - 1, Some(u64::MAX)), // Near overflow
        ];
        
        for (seq_num, expected) in boundary_cases {
            let result = TransactionValidator::validate_sequence_number(seq_num, expected);
            // All should be valid (within bounds)
            assert!(result.is_valid, "Sequence {} with expected {:?} should be valid", seq_num, expected);
        }
        
        // Test gap warnings
        let gap_cases = vec![
            (15, Some(5)),  // Large gap (should warn)
            (20, Some(5)),  // Very large gap (should warn)
            (5, Some(15)),  // Backwards (should error)
        ];
        
        for (seq_num, expected) in gap_cases {
            let result = TransactionValidator::validate_sequence_number(seq_num, expected);
            if seq_num < expected.unwrap_or(0) {
                assert!(!result.is_valid, "Backwards sequence should be invalid");
            } else if seq_num > expected.unwrap_or(0) + 10 {
                assert!(!result.warnings.is_empty(), "Large gaps should generate warnings");
            }
        }
    }

    #[test]
    fn test_transaction_argument_edge_cases() {
        // Test empty arguments
        let empty_args: Vec<Vec<u8>> = vec![];
        let result = TransactionValidator::validate_transaction_arguments(&empty_args);
        assert!(result.is_valid);
        
        // Test single empty argument
        let single_empty = vec![vec![]];
        let result = TransactionValidator::validate_transaction_arguments(&single_empty);
        assert!(result.is_valid);
        assert!(!result.warnings.is_empty()); // Should warn about empty arg
        
        // Test maximum argument count
        let max_args: Vec<Vec<u8>> = (0..256).map(|i| vec![i as u8]).collect();
        let result = TransactionValidator::validate_transaction_arguments(&max_args);
        assert!(result.is_valid);
        
        // Test over maximum argument count
        let too_many_args: Vec<Vec<u8>> = (0..257).map(|i| vec![i as u8]).collect();
        let result = TransactionValidator::validate_transaction_arguments(&too_many_args);
        assert!(!result.is_valid);
        
        // Test large individual arguments
        let large_args = vec![
            vec![1u8; 1024],   // 1KB (should warn)
            vec![2u8; 2048],   // 2KB (should warn)
            vec![3u8; 10000],  // 10KB (should warn)
        ];
        let result = TransactionValidator::validate_transaction_arguments(&large_args);
        assert!(result.is_valid);
        assert!(!result.warnings.is_empty());
        
        // Test extremely large total size
        let huge_args: Vec<Vec<u8>> = (0..100).map(|_| vec![1u8; 1000]).collect();
        let result = TransactionValidator::validate_transaction_arguments(&huge_args);
        assert!(!result.warnings.is_empty()); // Should warn about large total size
    }

    #[test]
    fn test_type_argument_edge_cases() {
        // Test empty type arguments
        let empty_types: Vec<String> = vec![];
        let result = TransactionValidator::validate_type_arguments(&empty_types);
        assert!(result.is_valid);
        
        // Test maximum type argument count
        let max_types: Vec<String> = (0..32).map(|i| format!("u{}", i)).collect();
        let result = TransactionValidator::validate_type_arguments(&max_types);
        assert!(result.is_valid);
        
        // Test over maximum
        let too_many_types: Vec<String> = (0..33).map(|i| format!("u{}", i)).collect();
        let result = TransactionValidator::validate_type_arguments(&too_many_types);
        assert!(!result.is_valid);
        
        // Test unusual but potentially valid type formats
        let unusual_types = vec![
            "vector<vector<vector<u8>>>".to_string(), // Deeply nested
            "0x1::module_name_with_underscores::TypeName".to_string(),
            "vector<0x1::coin::Coin<0x1::aptos_coin::AptosCoin>>".to_string(), // Complex generic
        ];
        let result = TransactionValidator::validate_type_arguments(&unusual_types);
        assert!(result.is_valid);
        
        // Test invalid formats
        let invalid_types = vec![
            "".to_string(),          // Empty
            "@#$%".to_string(),      // Invalid characters
            "vector<>".to_string(),  // Empty generic
        ];
        
        for invalid_type in &invalid_types {
            let result = TransactionValidator::validate_type_arguments(&vec![invalid_type.clone()]);
            if invalid_type.is_empty() {
                assert!(!result.is_valid); // Empty should error
            } else {
                // Others might just warn
                assert!(result.is_valid || !result.warnings.is_empty());
            }
        }
    }

    #[test]
    fn test_batch_configuration_edge_cases() {
        // Test minimum batch size
        let result = TransactionValidator::validate_batch_parameters(1, None);
        assert!(result.is_valid);
        
        // Test zero batch size (should error)
        let result = TransactionValidator::validate_batch_parameters(0, None);
        assert!(!result.is_valid);
        
        // Test maximum batch size
        let result = TransactionValidator::validate_batch_parameters(100, None);
        assert!(result.is_valid);
        
        // Test over maximum
        let result = TransactionValidator::validate_batch_parameters(101, None);
        assert!(!result.is_valid);
        
        // Test retry edge cases
        let retry_cases = vec![
            Some(0),   // No retries
            Some(1),   // Single retry
            Some(10),  // At warning threshold
            Some(11),  // Should warn
            Some(100), // Excessive retries
        ];
        
        for retries in retry_cases {
            let result = TransactionValidator::validate_batch_parameters(50, retries);
            assert!(result.is_valid);
            
            if let Some(retry_count) = retries {
                if retry_count > 10 {
                    assert!(!result.warnings.is_empty(), "High retry count should warn");
                }
            }
        }
    }

    #[test]
    fn test_circuit_breaker_edge_cases() {
        // Test circuit with threshold of 1
        let mut breaker = CircuitBreaker::new(CircuitBreakerConfig {
            failure_threshold: 1,
            recovery_timeout: Duration::from_millis(1),
            half_open_max_calls: 1,
        });
        
        assert_eq!(breaker.state(), &CircuitState::Closed);
        
        // Single failure should open it
        breaker.record_failure();
        assert_eq!(breaker.state(), &CircuitState::Open);
        
        // Test with zero threshold (edge case)
        let mut zero_threshold_breaker = CircuitBreaker::new(CircuitBreakerConfig {
            failure_threshold: 0,
            recovery_timeout: Duration::from_millis(1),
            half_open_max_calls: 1,
        });
        
        // Even with zero threshold, it should start closed
        assert_eq!(zero_threshold_breaker.state(), &CircuitState::Closed);
        
        // But any failure should open it immediately
        zero_threshold_breaker.record_failure();
        assert_eq!(zero_threshold_breaker.state(), &CircuitState::Open);
        
        // Test very long recovery timeout
        let mut long_timeout_breaker = CircuitBreaker::new(CircuitBreakerConfig {
            failure_threshold: 1,
            recovery_timeout: Duration::from_secs(3600), // 1 hour
            half_open_max_calls: 1,
        });
        
        long_timeout_breaker.record_failure();
        assert_eq!(long_timeout_breaker.state(), &CircuitState::Open);
        
        // Should not recover immediately
        assert!(!long_timeout_breaker.can_execute());
    }

    #[test]
    fn test_retry_config_edge_cases() {
        // Test with zero delays
        let zero_config = RetryConfig {
            max_attempts: 1,
            initial_delay: Duration::ZERO,
            max_delay: Duration::ZERO,
            backoff_multiplier: 1.0,
            jitter: false,
        };
        
        let delay = zero_config.calculate_delay(0);
        assert_eq!(delay, Duration::ZERO);
        
        // Test with very high multiplier
        let high_multiplier_config = RetryConfig {
            max_attempts: 5,
            initial_delay: Duration::from_millis(1),
            max_delay: Duration::from_secs(1),
            backoff_multiplier: 100.0, // Extremely high
            jitter: false,
        };
        
        let delay = high_multiplier_config.calculate_delay(3);
        // Should be capped at max_delay
        assert_eq!(delay, Duration::from_secs(1));
        
        // Test with fractional multiplier
        let fractional_config = RetryConfig {
            max_attempts: 5,
            initial_delay: Duration::from_millis(100),
            max_delay: Duration::from_secs(10),
            backoff_multiplier: 0.5, // Decreasing delays
            jitter: false,
        };
        
        let delay1 = fractional_config.calculate_delay(0);
        let delay2 = fractional_config.calculate_delay(1);
        // With multiplier < 1, delays should decrease
        assert!(delay2 <= delay1);
    }

    #[test]
    fn test_account_data_edge_cases() {
        // Test with extreme values
        let extreme_info = AccountInfo {
            address: AccountAddress::from_str("0x1").unwrap(),
            sequence_number: u64::MAX,
            authentication_key: "x".repeat(1000), // Very long auth key
        };
        
        // Should serialize/deserialize successfully
        let serialized = serde_json::to_string(&extreme_info).unwrap();
        let _deserialized: AccountInfo = serde_json::from_str(&serialized).unwrap();
        
        // Test empty collections
        let empty_balances = AccountBalances {
            address: AccountAddress::from_str("0x1").unwrap(),
            balances: std::collections::HashMap::new(),
        };
        
        assert!(empty_balances.balances.is_empty());
        
        // Test with many balances
        let mut many_balances = std::collections::HashMap::new();
        for i in 0..1000 {
            many_balances.insert(format!("coin_type_{}", i), i.to_string());
        }
        
        let large_balances = AccountBalances {
            address: AccountAddress::from_str("0x1").unwrap(),
            balances: many_balances,
        };
        
        assert_eq!(large_balances.balances.len(), 1000);
        
        // Test with extreme transaction data
        let extreme_tx = AccountTransaction {
            version: u64::MAX,
            hash: "0x".repeat(500), // Very long hash
            gas_used: u64::MAX,
            success: true,
            vm_status: Some("x".repeat(10000)), // Very long status
            timestamp: Some(u64::MAX),
        };
        
        // Should serialize successfully
        let _serialized = serde_json::to_string(&extreme_tx).unwrap();
    }

    #[test]
    fn test_batch_types_edge_cases() {
        // Test empty batch
        let empty_batch = BatchTransactionRequest::new(vec![]);
        assert!(empty_batch.is_empty());
        assert_eq!(empty_batch.transaction_count(), 0);
        
        // Test batch with many transactions
        let many_transactions: Vec<_> = (0..100)
            .map(|i| TestDataGenerator::test_transaction(
                TestDataGenerator::test_address(i as u8), 
                i
            ))
            .collect();
        
        let large_batch = BatchTransactionRequest::new(many_transactions);
        assert_eq!(large_batch.transaction_count(), 100);
        assert!(!large_batch.is_empty());
        
        // Test batch progress with edge values
        let extreme_progress = BatchProgress {
            total_transactions: u64::MAX,
            submitted_transactions: u64::MAX - 1,
            confirmed_transactions: u64::MAX - 2,
            failed_transactions: 1,
            completion_percentage: 99.999,
        };
        
        assert_eq!(extreme_progress.total_transactions, u64::MAX);
        assert_eq!(extreme_progress.failed_transactions, 1);
        
        // Test batch status response success rate edge cases
        let zero_total_response = BatchStatusResponse {
            batch_id: "test".to_string(),
            status: BatchStatus::Completed,
            progress: BatchProgress {
                total_transactions: 0,
                submitted_transactions: 0,
                confirmed_transactions: 0,
                failed_transactions: 0,
                completion_percentage: 0.0,
            },
            transaction_results: None,
            created_at: 0,
            updated_at: 0,
        };
        
        assert_eq!(zero_total_response.success_rate(), 0.0);
        
        // Test 100% success rate
        let perfect_response = BatchStatusResponse {
            batch_id: "test".to_string(),
            status: BatchStatus::Completed,
            progress: BatchProgress {
                total_transactions: 100,
                submitted_transactions: 100,
                confirmed_transactions: 100,
                failed_transactions: 0,
                completion_percentage: 100.0,
            },
            transaction_results: None,
            created_at: 0,
            updated_at: 0,
        };
        
        assert_eq!(perfect_response.success_rate(), 100.0);
    }

    #[tokio::test]
    async fn test_mock_client_edge_cases() {
        // Test with extreme network delays
        let slow_client = MockAptosClient::new(MockConfig {
            should_succeed: true,
            network_delay: Duration::from_millis(100),
            simulate_timeout: false,
            error_message: None,
        });
        
        let start = std::time::Instant::now();
        let _ = slow_client.get_account_balance("0x1").await;
        let elapsed = start.elapsed();
        
        // Should take at least the configured delay
        assert!(elapsed >= Duration::from_millis(90)); // Allow some tolerance
        
        // Test concurrent operations
        let client = MockAptosClient::with_success();
        let futures = (0..10).map(|i| {
            let addr = format!("0x{}", i);
            client.get_account_balance(&addr)
        });
        
        let results = future::join_all(futures).await;
        
        // All should succeed
        for result in results {
            assert!(result.is_ok());
        }
        
        // Check that all operations were tracked
        let state = client.get_state();
        let state_guard = state.lock().unwrap();
        assert_eq!(state_guard.get_call_count("get_account_balance"), 10);
    }

    #[test]
    fn test_validation_comprehensive_edge_cases() {
        // Test comprehensive validation with edge case inputs
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        
        // Test with all maximum values
        let result = validate_transaction_completely(
            &format!("0x{}", "f".repeat(64)), // Max length address
            u64::MAX,                          // Max sequence number
            100_000,                          // High gas price
            2_000_000,                        // Max gas amount
            now + 3600,                       // 1 hour expiration
            &format!("0x{}", "f".repeat(64)), // Max module address
            &"a".repeat(100),                 // Long module name
            &"z".repeat(100),                 // Long function name
            &(0..32).map(|i| format!("T{}", i)).collect::<Vec<_>>(), // Max type args
            &(0..256).map(|i| vec![i as u8; 100]).collect::<Vec<_>>(), // Max args
        );
        
        // Should still be valid or have only warnings
        if !result.is_valid {
            // If not valid, check that errors are reasonable
            println!("Validation errors: {:?}", result.errors);
            // Most errors should be about format, not crashes
            assert!(result.errors.iter().all(|e| !e.contains("panic") && !e.contains("crash")));
        }
        
        // Test with all minimum/unusual values
        let result = validate_transaction_completely(
            "0x1",                    // Min address
            0,                        // Min sequence
            100,                      // Min gas price
            1000,                     // Min gas amount
            now + 31,                 // Min reasonable expiration
            "0x1",                    // Min module address
            "a",                      // Min module name
            "z",                      // Min function name
            &[],                      // No type args
            &[],                      // No args
        );
        
        assert!(result.is_valid, "Minimal valid transaction should pass");
    }
}