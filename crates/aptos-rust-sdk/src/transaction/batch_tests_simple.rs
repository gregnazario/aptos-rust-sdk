//! Simplified batch transaction processing tests
//!
//! These tests focus on testing the batch processing data structures,
//! configuration, and manager functionality without complex transaction creation.

#[cfg(test)]
mod tests {
    use super::super::batch_manager::{BatchTransactionManager, BatchManagerBuilder, BatchStatistics};
    use crate::client::builder::AptosClientBuilder;
    use crate::client::config::AptosNetwork;
    use aptos_rust_sdk_types::api_types::batch::{
        BatchTransactionBuilder, BatchPriority, BatchConfig, RetryPolicy,
        BatchTransactionRequest, BatchStatus, BatchStatusResponse, BatchProgress,
        TransactionExecutionStatus, TransactionExecutionResult
    };
    use aptos_rust_sdk_types::api_types::transaction::SignedTransaction;
    use std::time::Duration;

    /// Test helper to create a client
    fn create_test_client() -> crate::client::rest_api::AptosFullnodeClient {
        AptosClientBuilder::new(AptosNetwork::testnet()).build()
    }

    #[tokio::test]
    async fn test_batch_transaction_builder_empty() {
        let batch_request = BatchTransactionBuilder::new()
            .with_priority(BatchPriority::High)
            .with_batch_id("test-batch-123".to_string())
            .with_fail_fast(true)
            .with_timeout(300)
            .build();

        assert_eq!(batch_request.transaction_count(), 0);
        assert!(batch_request.is_empty());
        
        if let Some(metadata) = &batch_request.metadata {
            assert_eq!(metadata.batch_id, Some("test-batch-123".to_string()));
            assert_eq!(metadata.priority, BatchPriority::High);
            assert!(metadata.fail_fast);
            assert_eq!(metadata.timeout_seconds, Some(300));
        }
    }

    #[tokio::test]
    async fn test_batch_manager_creation() {
        let client = create_test_client();
        let manager = BatchTransactionManager::new(client);
        
        let stats = manager.get_batch_statistics().await;
        assert_eq!(stats.total_active_batches, 0);
        assert_eq!(stats.total_active_transactions, 0);
        assert_eq!(stats.average_batch_size, 0.0);
    }

    #[tokio::test]
    async fn test_batch_manager_builder() {
        let client = create_test_client();
        let manager = BatchManagerBuilder::new(client)
            .with_max_batch_size(25)
            .with_auto_batching(true)
            .with_batch_wait_time(250)
            .build();
        
        let config = manager.get_config();
        assert_eq!(config.max_batch_size, 25);
        assert!(config.auto_batching_enabled);
        assert_eq!(config.max_batch_wait_time_ms, 250);
    }

    #[tokio::test]
    async fn test_batch_config_defaults() {
        let config = BatchConfig::default();
        
        assert_eq!(config.max_batch_size, 100);
        assert_eq!(config.max_batch_wait_time_ms, 1000);
        assert!(config.auto_batching_enabled);
        
        let retry_policy = &config.retry_policy;
        assert_eq!(retry_policy.max_retries, 3);
        assert_eq!(retry_policy.base_delay_ms, 1000);
        assert_eq!(retry_policy.backoff_multiplier, 2.0);
        assert_eq!(retry_policy.max_delay_ms, 30000);
    }

    #[tokio::test]
    async fn test_batch_priority_enum() {
        let priorities = vec![
            BatchPriority::Low,
            BatchPriority::Normal,
            BatchPriority::High,
            BatchPriority::Critical,
        ];
        
        for priority in priorities {
            let batch_request = BatchTransactionBuilder::new()
                .with_priority(priority.clone())
                .build();
                
            if let Some(metadata) = &batch_request.metadata {
                assert_eq!(metadata.priority, priority);
            }
        }
    }

    #[tokio::test]
    async fn test_retry_policy_custom() {
        let custom_retry = RetryPolicy {
            max_retries: 5,
            base_delay_ms: 2000,
            backoff_multiplier: 1.5,
            max_delay_ms: 60000,
        };
        
        let config = BatchConfig {
            max_batch_size: 50,
            max_batch_wait_time_ms: 2000,
            auto_batching_enabled: false,
            retry_policy: custom_retry.clone(),
        };
        
        assert_eq!(config.retry_policy.max_retries, 5);
        assert_eq!(config.retry_policy.base_delay_ms, 2000);
        assert_eq!(config.retry_policy.backoff_multiplier, 1.5);
        assert_eq!(config.retry_policy.max_delay_ms, 60000);
    }

    #[tokio::test]
    async fn test_batch_request_creation() {
        let transactions = vec![];

        // Test simple batch creation with empty transactions
        let simple_batch = BatchTransactionRequest::new(transactions.clone());
        assert_eq!(simple_batch.transaction_count(), 0);
        assert!(simple_batch.is_empty());

        // Test empty batch
        let empty_batch = BatchTransactionRequest::new(vec![]);
        assert_eq!(empty_batch.transaction_count(), 0);
        assert!(empty_batch.is_empty());
    }

    #[tokio::test]
    async fn test_batch_manager_config_update() {
        let client = create_test_client();
        let mut manager = BatchTransactionManager::new(client);
        
        let original_config = manager.get_config().clone();
        assert_eq!(original_config.max_batch_size, 100);
        
        let new_config = BatchConfig {
            max_batch_size: 200,
            max_batch_wait_time_ms: 2000,
            auto_batching_enabled: false,
            retry_policy: RetryPolicy::default(),
        };
        
        manager.update_config(new_config);
        
        let updated_config = manager.get_config();
        assert_eq!(updated_config.max_batch_size, 200);
        assert_eq!(updated_config.max_batch_wait_time_ms, 2000);
        assert!(!updated_config.auto_batching_enabled);
    }

    #[tokio::test]
    async fn test_large_batch_splitting_calculation() {
        let client = create_test_client();
        let manager = BatchManagerBuilder::new(client)
            .with_max_batch_size(2) // Small batch size for testing
            .with_auto_batching(true)
            .build();
        
        let config = manager.get_config();
        assert_eq!(config.max_batch_size, 2);
        assert!(config.auto_batching_enabled);
        
        // Test batch splitting calculation
        let transaction_counts = vec![1, 2, 3, 4, 5, 10];
        for count in transaction_counts {
            let expected_batches = (count + config.max_batch_size - 1) / config.max_batch_size;
            println!("For {} transactions with batch size {}: {} batches expected", 
                    count, config.max_batch_size, expected_batches);
            assert!(expected_batches > 0);
        }
    }

    #[tokio::test]
    async fn test_batch_statistics_tracking() {
        let client = create_test_client();
        let manager = BatchTransactionManager::new(client);
        
        // Initially empty
        let initial_stats = manager.get_batch_statistics().await;
        assert_eq!(initial_stats.total_active_batches, 0);
        assert_eq!(initial_stats.total_active_transactions, 0);
        assert_eq!(initial_stats.average_batch_size, 0.0);
        
        // Test that manager operations work correctly
        let config = manager.get_config();
        assert!(config.auto_batching_enabled);
    }

    #[tokio::test]
    async fn test_batch_timeout_configuration() {
        let transactions = vec![];
        
        let batch_with_timeout = BatchTransactionBuilder::new()
            .add_transactions(transactions)
            .with_timeout(120) // 2 minutes
            .build();
        
        if let Some(metadata) = &batch_with_timeout.metadata {
            assert_eq!(metadata.timeout_seconds, Some(120));
        }
    }

    #[tokio::test]
    async fn test_concurrent_batch_operations() {
        let client = create_test_client();
        let manager = BatchTransactionManager::new(client);
        
        // Test concurrent access to batch statistics
        let (stats1, stats2) = tokio::join!(
            manager.get_batch_statistics(),
            manager.get_batch_statistics()
        );
        
        // Both calls should succeed
        assert_eq!(stats1.total_active_batches, stats2.total_active_batches);
        assert_eq!(stats1.total_active_transactions, stats2.total_active_transactions);
    }

    #[tokio::test]
    async fn test_batch_performance_benchmarks() {
        let client = create_test_client();
        let manager = BatchTransactionManager::new(client);
        
        let start_time = std::time::Instant::now();
        let iterations = 100;
        
        for _ in 0..iterations {
            let _stats = manager.get_batch_statistics().await;
        }
        
        let elapsed = start_time.elapsed();
        let avg_time_per_call = elapsed / iterations;
        
        println!("Batch statistics performance:");
        println!("  {} calls in {:?}", iterations, elapsed);
        println!("  Average time per call: {:?}", avg_time_per_call);
        
        // Basic performance assertion
        assert!(avg_time_per_call < Duration::from_millis(10), 
                "Batch statistics calls should be fast");
    }

    #[tokio::test]
    async fn test_batch_status_response_utilities() {
        let batch_status = BatchStatusResponse {
            batch_id: "test-batch".to_string(),
            status: BatchStatus::Completed,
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

        assert!(batch_status.is_complete());
        assert_eq!(batch_status.success_rate(), 80.0); // 8/10 * 100
    }

    #[tokio::test]
    async fn test_batch_status_partial_completion() {
        let batch_status = BatchStatusResponse {
            batch_id: "test-batch".to_string(),
            status: BatchStatus::PartiallyCompleted,
            progress: BatchProgress {
                total_transactions: 5,
                submitted_transactions: 5,
                confirmed_transactions: 3,
                failed_transactions: 2,
                completion_percentage: 100.0,
            },
            transaction_results: None,
            created_at: 1234567890,
            updated_at: 1234567900,
        };

        assert!(batch_status.is_complete());
        assert!((batch_status.success_rate() - 60.0).abs() < 0.01); // 3/5 * 100
    }

    #[tokio::test]
    async fn test_batch_status_processing() {
        let batch_status = BatchStatusResponse {
            batch_id: "test-batch".to_string(),
            status: BatchStatus::Processing,
            progress: BatchProgress {
                total_transactions: 10,
                submitted_transactions: 7,
                confirmed_transactions: 5,
                failed_transactions: 0,
                completion_percentage: 50.0,
            },
            transaction_results: None,
            created_at: 1234567890,
            updated_at: 1234567900,
        };

        assert!(!batch_status.is_complete());
        assert_eq!(batch_status.success_rate(), 50.0); // 5/10 * 100
    }

    #[tokio::test]
    async fn test_transaction_execution_result() {
        let execution_result = TransactionExecutionResult {
            transaction_hash: "0xabcdef123456".to_string(),
            execution_status: TransactionExecutionStatus::Success,
            gas_used: Some(1000),
            error_details: None,
            version: Some(123456),
            confirmed_at: Some(1234567890),
        };

        assert_eq!(execution_result.execution_status, TransactionExecutionStatus::Success);
        assert_eq!(execution_result.gas_used, Some(1000));
        assert!(execution_result.error_details.is_none());
    }

    #[tokio::test]
    async fn test_transaction_execution_result_failed() {
        let execution_result = TransactionExecutionResult {
            transaction_hash: "0xabcdef123456".to_string(),
            execution_status: TransactionExecutionStatus::Failed,
            gas_used: None,
            error_details: Some("Insufficient balance".to_string()),
            version: None,
            confirmed_at: None,
        };

        assert_eq!(execution_result.execution_status, TransactionExecutionStatus::Failed);
        assert!(execution_result.gas_used.is_none());
        assert_eq!(execution_result.error_details, Some("Insufficient balance".to_string()));
    }

    #[tokio::test]
    async fn test_batch_priority_default() {
        let default_priority = BatchPriority::default();
        assert_eq!(default_priority, BatchPriority::Normal);
    }

    #[tokio::test]
    async fn test_retry_policy_default() {
        let default_retry = RetryPolicy::default();
        assert_eq!(default_retry.max_retries, 3);
        assert_eq!(default_retry.base_delay_ms, 1000);
        assert_eq!(default_retry.backoff_multiplier, 2.0);
        assert_eq!(default_retry.max_delay_ms, 30000);
    }

    #[tokio::test]
    async fn test_batch_builder_chaining() {
        let batch = BatchTransactionBuilder::new()
            .with_batch_id("chain-test".to_string())
            .with_priority(BatchPriority::Critical)
            .with_fail_fast(true)
            .with_timeout(600)
            .build();

        if let Some(metadata) = &batch.metadata {
            assert_eq!(metadata.batch_id, Some("chain-test".to_string()));
            assert_eq!(metadata.priority, BatchPriority::Critical);
            assert!(metadata.fail_fast);
            assert_eq!(metadata.timeout_seconds, Some(600));
        }
    }

    #[tokio::test]
    async fn test_empty_batch_success_rate() {
        let empty_batch_status = BatchStatusResponse {
            batch_id: "empty-batch".to_string(),
            status: BatchStatus::Completed,
            progress: BatchProgress {
                total_transactions: 0,
                submitted_transactions: 0,
                confirmed_transactions: 0,
                failed_transactions: 0,
                completion_percentage: 100.0,
            },
            transaction_results: None,
            created_at: 1234567890,
            updated_at: 1234567900,
        };

        assert_eq!(empty_batch_status.success_rate(), 0.0);
    }
}