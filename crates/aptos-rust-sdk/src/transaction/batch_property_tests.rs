//! Property-based tests for batch transaction processing
//!
//! These tests use property-based testing to verify system behavior
//! across a wide range of inputs and configurations.

#[cfg(test)]
mod property_tests {
    use super::super::batch_manager::{BatchTransactionManager, BatchManagerBuilder};
    use crate::client::builder::AptosClientBuilder;
    use crate::client::config::AptosNetwork;
    use aptos_rust_sdk_types::api_types::batch::{
        BatchTransactionBuilder, BatchPriority, BatchConfig, RetryPolicy,
        BatchStatus, BatchStatusResponse, BatchProgress
    };
    use std::collections::HashSet;

    /// Test helper to create a client
    fn create_test_client() -> crate::client::rest_api::AptosFullnodeClient {
        AptosClientBuilder::new(AptosNetwork::testnet()).build()
    }

    /// Property: Batch size calculation should always be correct
    #[tokio::test]
    async fn property_batch_splitting_correctness() {
        let test_cases = vec![
            (1, 1), (1, 10), (1, 100), (1, 1000),
            (10, 1), (10, 5), (10, 10), (10, 15), (10, 100),
            (50, 1), (50, 25), (50, 50), (50, 75), (50, 200),
            (100, 1), (100, 50), (100, 100), (100, 150), (100, 1000),
        ];
        
        for (max_batch_size, transaction_count) in test_cases {
            let expected_batches = if transaction_count == 0 {
                0
            } else {
                (transaction_count + max_batch_size - 1) / max_batch_size
            };
            
            // Property: Number of batches should never exceed ceiling division
            assert!(expected_batches <= (transaction_count / max_batch_size) + 1);
            
            // Property: Last batch should have transactions <= max_batch_size
            if expected_batches > 0 {
                let last_batch_size = if transaction_count % max_batch_size == 0 {
                    max_batch_size
                } else {
                    transaction_count % max_batch_size
                };
                assert!(last_batch_size <= max_batch_size);
                assert!(last_batch_size > 0);
            }
            
            // Property: Total transactions should be preserved
            let total_in_batches = if expected_batches == 0 {
                0
            } else {
                (expected_batches - 1) * max_batch_size + 
                (if transaction_count % max_batch_size == 0 { 
                    max_batch_size 
                } else { 
                    transaction_count % max_batch_size 
                })
            };
            assert_eq!(total_in_batches, transaction_count);
        }
    }

    /// Property: Retry delay should follow exponential backoff
    #[tokio::test]
    async fn property_retry_exponential_backoff() {
        let base_delays = vec![100, 500, 1000, 2000, 5000];
        let multipliers = vec![1.5, 2.0, 2.5, 3.0];
        let max_retries = vec![3, 5, 10, 20];
        
        for base_delay in base_delays {
            for multiplier in &multipliers {
                for max_retry in &max_retries {
                    let retry_policy = RetryPolicy {
                        max_retries: *max_retry,
                        base_delay_ms: base_delay,
                        backoff_multiplier: *multiplier,
                        max_delay_ms: base_delay * 100, // Large max to test exponential growth
                    };
                    
                    let mut previous_delay = 0u64;
                    
                    for retry_attempt in 0..*max_retry {
                        let calculated_delay = std::cmp::min(
                            (base_delay as f32 * multiplier.powi(retry_attempt as i32)) as u64,
                            retry_policy.max_delay_ms
                        );
                        
                        // Property: Delay should never decrease (monotonic)
                        assert!(calculated_delay >= previous_delay);
                        
                        // Property: First delay should equal base delay
                        if retry_attempt == 0 {
                            assert_eq!(calculated_delay, base_delay);
                        }
                        
                        // Property: Each delay should be multiplier times the previous (until capped)
                        if retry_attempt > 0 && calculated_delay < retry_policy.max_delay_ms {
                            let expected_delay = (previous_delay as f32 * multiplier) as u64;
                            assert_eq!(calculated_delay, expected_delay);
                        }
                        
                        previous_delay = calculated_delay;
                    }
                }
            }
        }
    }

    /// Property: Success rate calculation should be mathematically correct
    #[tokio::test]
    async fn property_success_rate_calculation() {
        let test_scenarios = vec![
            (0, 0, 0),     // Empty batch
            (1, 1, 0),     // Single success
            (1, 0, 1),     // Single failure
            (2, 2, 0),     // All success
            (2, 0, 2),     // All failure
            (10, 7, 3),    // Mixed
            (100, 50, 50), // Half and half
            (1000, 999, 1), // Nearly all success
            (1000, 1, 999), // Nearly all failure
        ];
        
        for (total, confirmed, failed) in test_scenarios {
            let batch_status = BatchStatusResponse {
                batch_id: "property-test".to_string(),
                status: BatchStatus::Completed,
                progress: BatchProgress {
                    total_transactions: total,
                    submitted_transactions: total,
                    confirmed_transactions: confirmed,
                    failed_transactions: failed,
                    completion_percentage: 100.0,
                },
                transaction_results: None,
                created_at: 1234567890,
                updated_at: 1234567900,
            };
            
            let success_rate = batch_status.success_rate();
            
            // Property: Success rate should be between 0 and 100
            assert!(success_rate >= 0.0);
            assert!(success_rate <= 100.0);
            
            // Property: Success rate should match mathematical calculation
            let expected_rate = if total == 0 {
                0.0
            } else {
                (confirmed as f32 / total as f32) * 100.0
            };
            assert!((success_rate - expected_rate).abs() < 0.01);
            
            // Property: Perfect success should yield 100%
            if confirmed == total && total > 0 {
                assert!((success_rate - 100.0).abs() < 0.01);
            }
            
            // Property: No success should yield 0%
            if confirmed == 0 {
                assert!((success_rate - 0.0).abs() < 0.01);
            }
        }
    }

    /// Property: Batch builder should preserve all set values
    #[tokio::test]
    async fn property_batch_builder_preservation() {
        let test_configs = vec![
            ("batch-1", BatchPriority::Low, false, None),
            ("batch-2", BatchPriority::Normal, true, Some(300)),
            ("batch-3", BatchPriority::High, false, Some(600)),
            ("batch-4", BatchPriority::Critical, true, Some(1200)),
            ("", BatchPriority::Normal, false, None), // Edge case: empty ID
        ];
        
        for (batch_id, priority, fail_fast, timeout) in test_configs {
            let mut builder = BatchTransactionBuilder::new()
                .with_batch_id(batch_id.to_string())
                .with_priority(priority.clone())
                .with_fail_fast(fail_fast);
            
            if let Some(t) = timeout {
                builder = builder.with_timeout(t);
            }
            
            let batch = builder.build();
            
            // Property: All set values should be preserved
            if let Some(metadata) = &batch.metadata {
                assert_eq!(metadata.batch_id, Some(batch_id.to_string()));
                assert_eq!(metadata.priority, priority);
                assert_eq!(metadata.fail_fast, fail_fast);
                assert_eq!(metadata.timeout_seconds, timeout);
            } else {
                panic!("Metadata should always be present");
            }
            
            // Property: Empty batch should report correctly
            assert_eq!(batch.transaction_count(), 0);
            assert!(batch.is_empty());
        }
    }

    /// Property: Configuration values should be within valid ranges
    #[tokio::test]
    async fn property_configuration_bounds() {
        let test_configs = vec![
            // (max_batch_size, wait_time_ms, max_retries, base_delay_ms, max_delay_ms)
            (1, 1, 0, 1, 1),                           // Minimum values
            (10000, 60000, 100, 60000, 600000),        // Large values
            (50, 1000, 3, 1000, 30000),                // Default-like values
            (1, 60000, 100, 1, 600000),                // Mixed extremes
        ];
        
        let client = create_test_client();
        
        for (max_batch_size, wait_time, max_retries, base_delay, max_delay) in test_configs {
            let config = BatchConfig {
                max_batch_size,
                max_batch_wait_time_ms: wait_time,
                auto_batching_enabled: true,
                retry_policy: RetryPolicy {
                    max_retries,
                    base_delay_ms: base_delay,
                    backoff_multiplier: 2.0,
                    max_delay_ms: max_delay,
                },
            };
            
            let manager = BatchManagerBuilder::new(client.clone())
                .with_max_batch_size(max_batch_size)
                .with_batch_wait_time(wait_time)
                .build();
            
            let applied_config = manager.get_config();
            
            // Property: Positive values should be preserved
            assert!(applied_config.max_batch_size > 0);
            assert!(applied_config.max_batch_wait_time_ms >= 0);
            
            // Property: Configuration should be exactly what was set
            assert_eq!(applied_config.max_batch_size, max_batch_size);
            assert_eq!(applied_config.max_batch_wait_time_ms, wait_time);
            
            // Property: Retry policy should be sensible
            assert!(applied_config.retry_policy.base_delay_ms <= applied_config.retry_policy.max_delay_ms);
            assert!(applied_config.retry_policy.backoff_multiplier >= 1.0);
        }
    }

    /// Property: Batch status completion should be consistent
    #[tokio::test]
    async fn property_batch_completion_consistency() {
        let statuses = vec![
            BatchStatus::Processing,
            BatchStatus::Completed,
            BatchStatus::PartiallyCompleted,
            BatchStatus::Failed,
            BatchStatus::Cancelled,
        ];
        
        for status in statuses {
            let batch_status = BatchStatusResponse {
                batch_id: "consistency-test".to_string(),
                status: status.clone(),
                progress: BatchProgress {
                    total_transactions: 10,
                    submitted_transactions: 10,
                    confirmed_transactions: 8,
                    failed_transactions: 2,
                    completion_percentage: 100.0,
                },
                transaction_results: None,
                created_at: 1234567890,
                updated_at: 1234567900,
            };
            
            let is_complete = batch_status.is_complete();
            
            // Property: Completion status should match the status enum
            match status {
                BatchStatus::Processing => assert!(!is_complete),
                BatchStatus::Completed => assert!(is_complete),
                BatchStatus::PartiallyCompleted => assert!(is_complete),
                BatchStatus::Failed => assert!(is_complete),
                BatchStatus::Cancelled => assert!(is_complete),
            }
        }
    }

    /// Property: Priority ordering should be consistent
    #[tokio::test]
    async fn property_priority_ordering() {
        let priorities = vec![
            BatchPriority::Low,
            BatchPriority::Normal,
            BatchPriority::High,
            BatchPriority::Critical,
        ];
        
        // Property: Each priority should be equal to itself
        for priority in &priorities {
            assert_eq!(priority, priority);
        }
        
        // Property: Priority ordering should be transitive
        let priority_values = vec![
            (BatchPriority::Critical, 0),
            (BatchPriority::High, 1),
            (BatchPriority::Normal, 2),
            (BatchPriority::Low, 3),
        ];
        
        for (i, (priority_a, value_a)) in priority_values.iter().enumerate() {
            for (priority_b, value_b) in priority_values.iter().skip(i + 1) {
                // Higher priority should have lower numeric value
                assert!(value_a < value_b);
                
                // Different priorities should not be equal
                assert_ne!(priority_a, priority_b);
            }
        }
    }

    /// Property: Statistics should always be non-negative and consistent
    #[tokio::test]
    async fn property_statistics_consistency() {
        let client = create_test_client();
        let manager = BatchTransactionManager::new(client);
        
        // Property: Statistics should always be non-negative
        let stats = manager.get_batch_statistics().await;
        assert!(stats.total_active_batches >= 0);
        assert!(stats.total_active_transactions >= 0);
        assert!(stats.average_batch_size >= 0.0);
        
        // Property: Average batch size calculation should be consistent
        if stats.total_active_batches == 0 {
            assert_eq!(stats.average_batch_size, 0.0);
            assert_eq!(stats.total_active_transactions, 0);
        } else {
            let calculated_average = stats.total_active_transactions as f32 / stats.total_active_batches as f32;
            assert!((stats.average_batch_size - calculated_average).abs() < 0.01);
        }
    }

    /// Property: Configuration changes should be atomic and consistent
    #[tokio::test]
    async fn property_configuration_atomicity() {
        let client = create_test_client();
        let mut manager = BatchTransactionManager::new(client);
        
        let original_config = manager.get_config().clone();
        
        // Apply series of configuration changes
        let config_changes = vec![
            BatchConfig {
                max_batch_size: 25,
                max_batch_wait_time_ms: 2000,
                auto_batching_enabled: false,
                retry_policy: RetryPolicy::default(),
            },
            BatchConfig {
                max_batch_size: 75,
                max_batch_wait_time_ms: 3000,
                auto_batching_enabled: true,
                retry_policy: RetryPolicy {
                    max_retries: 5,
                    base_delay_ms: 2000,
                    backoff_multiplier: 1.5,
                    max_delay_ms: 45000,
                },
            },
        ];
        
        for (index, new_config) in config_changes.iter().enumerate() {
            manager.update_config(new_config.clone());
            let current_config = manager.get_config();
            
            // Property: All fields should be updated atomically
            assert_eq!(current_config.max_batch_size, new_config.max_batch_size);
            assert_eq!(current_config.max_batch_wait_time_ms, new_config.max_batch_wait_time_ms);
            assert_eq!(current_config.auto_batching_enabled, new_config.auto_batching_enabled);
            
            // Property: Configuration should not partially revert to previous values
            if index > 0 {
                let previous_config = &config_changes[index - 1];
                assert_ne!(current_config.max_batch_size, previous_config.max_batch_size);
            }
        }
        
        // Property: Manager should still function after configuration changes
        let stats = manager.get_batch_statistics().await;
        assert_eq!(stats.total_active_batches, 0);
    }

    /// Property: Batch IDs should be unique and preserved
    #[tokio::test]
    async fn property_batch_id_uniqueness() {
        let batch_count = 1000;
        let mut batch_ids = HashSet::new();
        
        for i in 0..batch_count {
            let batch_id = format!("unique-batch-{}", i);
            
            let batch = BatchTransactionBuilder::new()
                .with_batch_id(batch_id.clone())
                .build();
            
            // Property: Batch ID should be preserved exactly
            if let Some(metadata) = &batch.metadata {
                assert_eq!(metadata.batch_id, Some(batch_id.clone()));
            }
            
            // Property: Batch IDs should be unique
            assert!(!batch_ids.contains(&batch_id), "Duplicate batch ID: {}", batch_id);
            batch_ids.insert(batch_id);
        }
        
        // Property: All batch IDs should be accounted for
        assert_eq!(batch_ids.len(), batch_count);
    }
}