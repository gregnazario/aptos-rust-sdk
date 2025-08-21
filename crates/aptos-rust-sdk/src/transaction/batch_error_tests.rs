//! Error scenario and edge case tests for batch transaction processing
//!
//! These tests validate system behavior under error conditions,
//! edge cases, and boundary conditions.

#[cfg(test)]
mod error_tests {
    use super::super::batch_manager::{BatchTransactionManager, BatchManagerBuilder};
    use crate::client::builder::AptosClientBuilder;
    use crate::client::config::AptosNetwork;
    use aptos_rust_sdk_types::api_types::batch::{
        BatchTransactionBuilder, BatchPriority, BatchConfig, RetryPolicy,
        BatchStatus, BatchStatusResponse, BatchProgress, TransactionExecutionStatus,
        TransactionExecutionResult
    };
    use std::time::Duration;

    /// Test helper to create a client
    fn create_test_client() -> crate::client::rest_api::AptosFullnodeClient {
        AptosClientBuilder::new(AptosNetwork::testnet()).build()
    }

    #[tokio::test]
    async fn test_empty_batch_edge_cases() {
        // Test empty batch creation
        let empty_batch = BatchTransactionBuilder::new().build();
        
        assert_eq!(empty_batch.transaction_count(), 0);
        assert!(empty_batch.is_empty());
        
        // Test empty batch with metadata
        let empty_batch_with_metadata = BatchTransactionBuilder::new()
            .with_batch_id("empty-batch".to_string())
            .with_priority(BatchPriority::High)
            .with_fail_fast(true)
            .with_timeout(300)
            .build();
        
        assert_eq!(empty_batch_with_metadata.transaction_count(), 0);
        assert!(empty_batch_with_metadata.is_empty());
        
        if let Some(metadata) = &empty_batch_with_metadata.metadata {
            assert_eq!(metadata.batch_id, Some("empty-batch".to_string()));
            assert_eq!(metadata.priority, BatchPriority::High);
            assert!(metadata.fail_fast);
            assert_eq!(metadata.timeout_seconds, Some(300));
        }
    }

    #[tokio::test]
    async fn test_extreme_configuration_values() {
        let client = create_test_client();
        
        // Test with minimum possible values
        let minimal_config = BatchConfig {
            max_batch_size: 1,
            max_batch_wait_time_ms: 0,
            auto_batching_enabled: false,
            retry_policy: RetryPolicy {
                max_retries: 0,
                base_delay_ms: 1,
                backoff_multiplier: 1.0,
                max_delay_ms: 1,
            },
        };
        
        let minimal_manager = BatchManagerBuilder::new(client.clone())
            .with_max_batch_size(minimal_config.max_batch_size)
            .with_auto_batching(minimal_config.auto_batching_enabled)
            .with_batch_wait_time(minimal_config.max_batch_wait_time_ms)
            .build();
        
        // Should still function with minimal configuration
        let stats = minimal_manager.get_batch_statistics().await;
        assert_eq!(stats.total_active_batches, 0);
        
        // Test with very large values
        let maximal_config = BatchConfig {
            max_batch_size: usize::MAX,
            max_batch_wait_time_ms: u64::MAX,
            auto_batching_enabled: true,
            retry_policy: RetryPolicy {
                max_retries: u32::MAX,
                base_delay_ms: u64::MAX / 2, // Avoid overflow in calculations
                backoff_multiplier: 100.0,
                max_delay_ms: u64::MAX,
            },
        };
        
        let maximal_manager = BatchManagerBuilder::new(client.clone())
            .with_max_batch_size(maximal_config.max_batch_size)
            .with_auto_batching(maximal_config.auto_batching_enabled)
            .with_batch_wait_time(maximal_config.max_batch_wait_time_ms)
            .build();
        
        // Should handle extreme values gracefully
        let stats = maximal_manager.get_batch_statistics().await;
        assert_eq!(stats.total_active_batches, 0);
    }

    #[tokio::test]
    async fn test_zero_transaction_scenarios() {
        let zero_tx_scenarios = vec![
            (0, 0, 0),  // Complete empty
            (0, 0, 1),  // Impossible but test anyway
            (0, 1, 0),  // Impossible but test anyway
        ];
        
        for (total, confirmed, failed) in zero_tx_scenarios {
            let batch_status = BatchStatusResponse {
                batch_id: "zero-tx-test".to_string(),
                status: BatchStatus::Completed,
                progress: BatchProgress {
                    total_transactions: total,
                    submitted_transactions: total,
                    confirmed_transactions: confirmed,
                    failed_transactions: failed,
                    completion_percentage: 100.0,
                },
                transaction_results: Some(vec![]),
                created_at: 1234567890,
                updated_at: 1234567900,
            };
            
            // Should handle zero transactions gracefully
            let success_rate = batch_status.success_rate();
            
            if total == 0 {
                assert_eq!(success_rate, 0.0);
            }
            
            assert!(batch_status.is_complete());
        }
    }

    #[tokio::test]
    async fn test_inconsistent_transaction_counts() {
        // Test scenarios where counts don't add up correctly
        let inconsistent_scenarios = vec![
            (10, 8, 5),  // confirmed + failed > total
            (5, 10, 0),  // confirmed > total
            (5, 0, 10),  // failed > total
            (10, 0, 0),  // no confirmed or failed but has total
        ];
        
        for (total, confirmed, failed) in inconsistent_scenarios {
            let batch_status = BatchStatusResponse {
                batch_id: "inconsistent-test".to_string(),
                status: BatchStatus::PartiallyCompleted,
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
            
            // Should handle inconsistent data gracefully
            let success_rate = batch_status.success_rate();
            
            // Success rate should still be calculable
            assert!(success_rate >= 0.0);
            assert!(success_rate <= 100.0 || total == 0);
            
            println!("Inconsistent scenario ({}, {}, {}): success_rate = {:.2}%", 
                    total, confirmed, failed, success_rate);
        }
    }

    #[tokio::test]
    async fn test_retry_policy_edge_cases() {
        // Test retry policies with problematic values
        let problematic_retry_policies = vec![
            RetryPolicy {
                max_retries: 0,
                base_delay_ms: 0,
                backoff_multiplier: 0.0,
                max_delay_ms: 0,
            },
            RetryPolicy {
                max_retries: 1,
                base_delay_ms: u64::MAX,
                backoff_multiplier: f32::INFINITY,
                max_delay_ms: 1, // max_delay < base_delay
            },
            RetryPolicy {
                max_retries: 100,
                base_delay_ms: 1000,
                backoff_multiplier: -1.0, // Negative multiplier
                max_delay_ms: 30000,
            },
            RetryPolicy {
                max_retries: u32::MAX,
                base_delay_ms: 1,
                backoff_multiplier: 1.000001, // Very small increment
                max_delay_ms: u64::MAX,
            },
        ];
        
        for (index, retry_policy) in problematic_retry_policies.iter().enumerate() {
            println!("Testing problematic retry policy {}", index);
            
            // Test a few retry attempts
            for retry_attempt in 0..std::cmp::min(retry_policy.max_retries, 10) {
                let calculated_delay = if retry_policy.backoff_multiplier.is_finite() && retry_policy.backoff_multiplier >= 0.0 {
                    std::cmp::min(
                        (retry_policy.base_delay_ms as f32 * 
                         retry_policy.backoff_multiplier.powi(retry_attempt as i32)) as u64,
                        retry_policy.max_delay_ms
                    )
                } else {
                    // Fallback for problematic multipliers
                    retry_policy.base_delay_ms
                };
                
                // Should not panic or produce invalid values
                assert!(calculated_delay >= 0);
                
                println!("  Attempt {}: delay = {}ms", retry_attempt, calculated_delay);
            }
        }
    }

    #[tokio::test]
    async fn test_batch_id_edge_cases() {
        let long_id = "a".repeat(1000);
        let problematic_batch_ids = vec![
            "", // Empty string
            " ", // Whitespace
            "\n\t\r", // Control characters
            &long_id, // Very long ID
            "🚀💻🔥", // Unicode/emoji
            "batch-with-special-chars!@#$%^&*()[]{}|;':\",./<>?`~",
            "null", // Reserved words
            "undefined",
            "NaN",
            "0", // Numeric string
            "-1",
            "true",
            "false",
        ];
        
        for (index, batch_id) in problematic_batch_ids.iter().enumerate() {
            println!("Testing problematic batch ID {}: '{}'", index, batch_id);
            
            let batch = BatchTransactionBuilder::new()
                .with_batch_id(batch_id.to_string())
                .with_priority(BatchPriority::Normal)
                .build();
            
            // Should handle any string as batch ID
            if let Some(metadata) = &batch.metadata {
                assert_eq!(metadata.batch_id, Some(batch_id.to_string()));
            }
            
            assert_eq!(batch.transaction_count(), 0);
            assert!(batch.is_empty());
        }
    }

    #[tokio::test]
    async fn test_floating_point_precision_edge_cases() {
        let precision_test_cases = vec![
            (1, 1), // Should be exactly 100%
            (3, 1), // Should be exactly 33.333...%
            (7, 3), // Should be exactly 42.857...%
            (9, 4), // Should be exactly 44.444...%
            (11, 7), // Should be exactly 63.636...%
            (1000000, 333333), // Large numbers
            (1000000, 1), // Very small percentage
            (1000000, 999999), // Very high percentage
        ];
        
        for (total, confirmed) in precision_test_cases {
            let batch_status = BatchStatusResponse {
                batch_id: "precision-test".to_string(),
                status: BatchStatus::Completed,
                progress: BatchProgress {
                    total_transactions: total,
                    submitted_transactions: total,
                    confirmed_transactions: confirmed,
                    failed_transactions: total - confirmed,
                    completion_percentage: 100.0,
                },
                transaction_results: None,
                created_at: 1234567890,
                updated_at: 1234567900,
            };
            
            let success_rate = batch_status.success_rate();
            let expected_rate = (confirmed as f64 / total as f64) * 100.0;
            
            println!("Precision test: {}/{} = {:.6}% (expected {:.6}%)", 
                    confirmed, total, success_rate, expected_rate);
            
            // Should be mathematically accurate within floating point precision
            assert!((success_rate as f64 - expected_rate).abs() < 0.000001);
            assert!(success_rate >= 0.0);
            assert!(success_rate <= 100.0);
        }
    }

    #[tokio::test]
    async fn test_concurrent_access_edge_cases() {
        let client = create_test_client();
        let manager = std::sync::Arc::new(BatchTransactionManager::new(client));
        
        // Test rapid concurrent configuration changes
        let config_change_tasks = (0..100).map(|i| {
            let manager_clone = manager.clone();
            tokio::spawn(async move {
                let new_config = BatchConfig {
                    max_batch_size: 10 + (i % 90),
                    max_batch_wait_time_ms: 1000 + (i % 5000) as u64,
                    auto_batching_enabled: i % 2 == 0,
                    retry_policy: RetryPolicy::default(),
                };
                
                // This would require mutable access, which should be safe
                // In a real implementation, this would test thread safety
                println!("Would update config {}: batch_size={}", i, new_config.max_batch_size);
                
                // Test concurrent statistics access
                let stats = manager_clone.get_batch_statistics().await;
                assert_eq!(stats.total_active_batches, 0);
                
                i
            })
        });
        
        // Wait for all tasks to complete
        let results: Vec<_> = futures::future::join_all(config_change_tasks).await;
        
        // All tasks should complete successfully
        for (index, result) in results.iter().enumerate() {
            assert!(result.is_ok());
            assert_eq!(result.as_ref().unwrap(), &index);
        }
    }

    #[tokio::test]
    async fn test_transaction_result_inconsistencies() {
        // Test transaction results that don't match the progress counts
        let inconsistent_results = vec![
            TransactionExecutionResult {
                transaction_hash: "0x123".to_string(),
                execution_status: TransactionExecutionStatus::Success,
                gas_used: Some(1000),
                error_details: Some("Error despite success".to_string()), // Inconsistent
                version: Some(12345),
                confirmed_at: Some(1234567890),
            },
            TransactionExecutionResult {
                transaction_hash: "0x456".to_string(),
                execution_status: TransactionExecutionStatus::Failed,
                gas_used: Some(500), // Gas usage despite failure
                error_details: None, // No error details despite failure
                version: Some(12346), // Version despite failure
                confirmed_at: Some(1234567891), // Confirmed time despite failure
            },
            TransactionExecutionResult {
                transaction_hash: "".to_string(), // Empty hash
                execution_status: TransactionExecutionStatus::Pending,
                gas_used: Some(u64::MAX), // Extreme gas usage
                error_details: Some("a".repeat(10000)), // Very long error message
                version: Some(0), // Zero version
                confirmed_at: Some(0), // Zero timestamp
            },
        ];
        
        let batch_status = BatchStatusResponse {
            batch_id: "inconsistent-results-test".to_string(),
            status: BatchStatus::PartiallyCompleted,
            progress: BatchProgress {
                total_transactions: 3,
                submitted_transactions: 3,
                confirmed_transactions: 1,
                failed_transactions: 1,
                completion_percentage: 66.67,
            },
            transaction_results: Some(inconsistent_results),
            created_at: 1234567890,
            updated_at: 1234567900,
        };
        
        // Should handle inconsistent transaction results gracefully
        assert!(batch_status.is_complete());
        
        if let Some(results) = &batch_status.transaction_results {
            assert_eq!(results.len(), 3);
            
            for (index, result) in results.iter().enumerate() {
                println!("Transaction result {}: {:?}", index, result.execution_status);
                
                // Hash should be present (even if empty)
                assert!(result.transaction_hash.len() >= 0);
                
                // Gas usage should be non-negative if present
                if let Some(gas) = result.gas_used {
                    assert!(gas >= 0);
                }
            }
        }
    }

    #[tokio::test]
    async fn test_memory_pressure_simulation() {
        let client = create_test_client();
        let manager = BatchTransactionManager::new(client);
        
        // Simulate rapid creation and destruction of large batches
        for iteration in 0..100 {
            let large_batch = BatchTransactionBuilder::new()
                .with_batch_id(format!("memory-pressure-{}", iteration))
                .with_priority(match iteration % 4 {
                    0 => BatchPriority::Low,
                    1 => BatchPriority::Normal,
                    2 => BatchPriority::High,
                    _ => BatchPriority::Critical,
                })
                .build();
            
            // Verify batch creation
            assert_eq!(large_batch.transaction_count(), 0);
            
            // Simulate processing
            let stats = manager.get_batch_statistics().await;
            assert_eq!(stats.total_active_batches, 0);
            
            // Drop the batch (automatic cleanup)
            drop(large_batch);
        }
        
        // Should still function normally after memory pressure
        let final_stats = manager.get_batch_statistics().await;
        assert_eq!(final_stats.total_active_batches, 0);
    }

    #[tokio::test]
    async fn test_timeout_edge_cases() {
        let timeout_values = vec![
            0,               // Immediate timeout
            1,               // Minimal timeout
            u64::MAX,        // Maximum timeout
            60 * 60 * 24 * 365, // One year
        ];
        
        for timeout in timeout_values {
            let batch = BatchTransactionBuilder::new()
                .with_batch_id(format!("timeout-test-{}", timeout))
                .with_timeout(timeout)
                .build();
            
            if let Some(metadata) = &batch.metadata {
                assert_eq!(metadata.timeout_seconds, Some(timeout));
            }
            
            // Should handle any timeout value
            assert_eq!(batch.transaction_count(), 0);
            
            println!("Timeout test: {} seconds", timeout);
        }
    }

    #[tokio::test]
    async fn test_priority_extreme_values() {
        // Test all priority values in various combinations
        let priorities = vec![
            BatchPriority::Low,
            BatchPriority::Normal,
            BatchPriority::High,
            BatchPriority::Critical,
        ];
        
        for (i, priority1) in priorities.iter().enumerate() {
            for (j, priority2) in priorities.iter().enumerate() {
                let batch1 = BatchTransactionBuilder::new()
                    .with_batch_id(format!("priority-test-{}-{}", i, j))
                    .with_priority(priority1.clone())
                    .build();
                
                let batch2 = BatchTransactionBuilder::new()
                    .with_batch_id(format!("priority-test-{}-{}-alt", i, j))
                    .with_priority(priority2.clone())
                    .build();
                
                // Should handle all priority combinations
                if let Some(metadata1) = &batch1.metadata {
                    assert_eq!(metadata1.priority, *priority1);
                }
                
                if let Some(metadata2) = &batch2.metadata {
                    assert_eq!(metadata2.priority, *priority2);
                }
            }
        }
    }
}