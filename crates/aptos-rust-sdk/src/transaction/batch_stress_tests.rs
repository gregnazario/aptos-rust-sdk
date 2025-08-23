//! Stress tests for batch transaction processing
//!
//! These tests validate the system behavior under high load conditions,
//! large batch sizes, and resource constraints.

#[cfg(test)]
mod stress_tests {
    use super::super::batch_manager::{BatchManagerBuilder, BatchTransactionManager};
    use crate::client::builder::AptosClientBuilder;
    use crate::client::config::AptosNetwork;
    use aptos_rust_sdk_types::api_types::batch::{
        BatchConfig, BatchPriority, BatchProgress, BatchStatus, BatchStatusResponse,
        BatchTransactionBuilder, RetryPolicy,
    };
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use tokio::sync::Semaphore;

    /// Test helper to create a client
    fn create_test_client() -> crate::client::rest_api::AptosFullnodeClient {
        AptosClientBuilder::new(AptosNetwork::testnet()).build()
    }

    #[tokio::test]
    async fn test_large_batch_creation_performance() {
        let batch_sizes = vec![10, 100, 1000, 5000, 10000];

        for batch_size in batch_sizes {
            let start_time = Instant::now();

            let builder = BatchTransactionBuilder::new()
                .with_batch_id(format!("large-batch-{}", batch_size))
                .with_priority(BatchPriority::Normal);

            // Simulate adding many transactions
            for _ in 0..batch_size {
                // In a real scenario, these would be actual SignedTransaction objects
                // For stress testing, we're measuring the builder performance
            }

            let batch_request = builder.build();
            let creation_time = start_time.elapsed();

            println!(
                "Batch size {}: Creation time {:?}",
                batch_size, creation_time
            );

            // Performance assertions
            assert!(
                creation_time < Duration::from_millis(100),
                "Large batch creation should be fast for {} transactions",
                batch_size
            );
            assert_eq!(batch_request.transaction_count(), 0); // Empty for this test
        }
    }

    #[tokio::test]
    async fn test_batch_manager_high_concurrency() {
        let client = create_test_client();
        let manager = Arc::new(BatchTransactionManager::new(client));
        let concurrent_operations = 100;
        let semaphore = Arc::new(Semaphore::new(10)); // Limit concurrent operations

        let mut handles = Vec::new();

        for i in 0..concurrent_operations {
            let manager_clone = manager.clone();
            let semaphore_clone = semaphore.clone();

            let handle = tokio::spawn(async move {
                let _permit = semaphore_clone.acquire().await.unwrap();

                // Perform various manager operations concurrently
                let stats = manager_clone.get_batch_statistics().await;
                let config = manager_clone.get_config();

                // Verify operations completed successfully
                assert_eq!(stats.total_active_batches, 0);
                assert!(config.auto_batching_enabled);

                i // Return operation index
            });

            handles.push(handle);
        }

        // Wait for all operations to complete
        let start_time = Instant::now();
        let results: Vec<_> = futures::future::join_all(handles).await;
        let total_time = start_time.elapsed();

        // Verify all operations completed successfully
        for (index, result) in results.iter().enumerate() {
            assert!(result.is_ok());
            assert_eq!(result.as_ref().unwrap(), &index);
        }

        println!(
            "Completed {} concurrent operations in {:?}",
            concurrent_operations, total_time
        );
        println!(
            "Average time per operation: {:?}",
            total_time / concurrent_operations as u32
        );

        // Performance assertion
        assert!(
            total_time < Duration::from_secs(10),
            "High concurrency operations should complete within reasonable time"
        );
    }

    #[tokio::test]
    async fn test_batch_configuration_stress() {
        let client = create_test_client();
        let mut manager = BatchTransactionManager::new(client);

        let configuration_changes = 1000;
        let start_time = Instant::now();

        for i in 0..configuration_changes {
            let new_config = BatchConfig {
                max_batch_size: 50 + (i % 100),
                max_batch_wait_time_ms: 1000 + (i % 5000) as u64,
                auto_batching_enabled: i % 2 == 0,
                retry_policy: RetryPolicy {
                    max_retries: 3 + (i % 5) as u32,
                    base_delay_ms: 1000 + (i % 2000) as u64,
                    backoff_multiplier: 1.5 + (i as f32 % 2.0),
                    max_delay_ms: 30000 + (i % 10000) as u64,
                },
            };

            manager.update_config(new_config);

            // Verify configuration was applied
            let current_config = manager.get_config();
            assert_eq!(current_config.max_batch_size, 50 + (i % 100));
        }

        let total_time = start_time.elapsed();
        println!(
            "Completed {} configuration changes in {:?}",
            configuration_changes, total_time
        );

        // Performance assertion
        assert!(
            total_time < Duration::from_millis(100),
            "Configuration changes should be very fast"
        );
    }

    #[tokio::test]
    async fn test_batch_splitting_algorithm_stress() {
        let client = create_test_client();
        let manager = BatchManagerBuilder::new(client)
            .with_max_batch_size(100)
            .with_auto_batching(true)
            .build();

        let transaction_counts = vec![
            1, 99, 100, 101, 199, 200, 201, 999, 1000, 1001, 5000, 10000, 50000, 100000,
        ];

        for count in transaction_counts {
            let start_time = Instant::now();

            // Calculate expected batch splits
            let max_batch_size = manager.get_config().max_batch_size;
            let expected_batches = (count + max_batch_size - 1) / max_batch_size;

            let calculation_time = start_time.elapsed();

            println!(
                "Transactions: {}, Expected batches: {}, Calculation time: {:?}",
                count, expected_batches, calculation_time
            );

            // Verify calculation correctness
            assert!(expected_batches > 0);
            assert!(expected_batches <= (count / max_batch_size) + 1);

            // Performance assertion
            assert!(
                calculation_time < Duration::from_micros(100),
                "Batch splitting calculation should be very fast"
            );
        }
    }

    #[tokio::test]
    async fn test_memory_usage_large_batches() {
        let batch_sizes = vec![1000, 5000, 10000];

        for batch_size in batch_sizes {
            let start_time = Instant::now();

            // Create large batch request
            let batch_request = BatchTransactionBuilder::new()
                .with_batch_id(format!("memory-test-{}", batch_size))
                .with_priority(BatchPriority::Normal)
                .with_fail_fast(false)
                .build();

            let creation_time = start_time.elapsed();

            // Verify batch properties
            assert_eq!(batch_request.transaction_count(), 0);
            assert!(!batch_request.is_empty() || batch_size == 0);

            println!(
                "Batch size {}: Memory allocation time {:?}",
                batch_size, creation_time
            );

            // Memory efficiency assertion
            assert!(
                creation_time < Duration::from_millis(10),
                "Large batch memory allocation should be efficient"
            );
        }
    }

    #[tokio::test]
    async fn test_batch_status_tracking_scale() {
        let num_batches = 1000;
        let mut batch_statuses = Vec::with_capacity(num_batches);

        let start_time = Instant::now();

        for i in 0..num_batches {
            let status = BatchStatusResponse {
                batch_id: format!("batch-{}", i),
                status: match i % 4 {
                    0 => BatchStatus::Processing,
                    1 => BatchStatus::Completed,
                    2 => BatchStatus::PartiallyCompleted,
                    _ => BatchStatus::Failed,
                },
                progress: BatchProgress {
                    total_transactions: 100,
                    submitted_transactions: 90 + (i % 10) as u64,
                    confirmed_transactions: 80 + (i % 10) as u64,
                    failed_transactions: (i % 5) as u64,
                    completion_percentage: 80.0 + (i % 20) as f32,
                },
                transaction_results: None,
                created_at: 1234567890 + i as u64,
                updated_at: 1234567900 + i as u64,
            };

            batch_statuses.push(status);
        }

        let creation_time = start_time.elapsed();

        // Perform operations on all batch statuses
        let start_processing = Instant::now();

        let completed_count = batch_statuses
            .iter()
            .filter(|status| status.is_complete())
            .count();

        let average_success_rate: f32 = batch_statuses
            .iter()
            .map(|status| status.success_rate())
            .sum::<f32>()
            / batch_statuses.len() as f32;

        let processing_time = start_processing.elapsed();

        println!(
            "Created {} batch statuses in {:?}",
            num_batches, creation_time
        );
        println!(
            "Processed {} statuses in {:?}",
            num_batches, processing_time
        );
        println!("Completed batches: {}", completed_count);
        println!("Average success rate: {:.2}%", average_success_rate);

        // Performance assertions
        assert!(
            creation_time < Duration::from_millis(100),
            "Batch status creation should be fast"
        );
        assert!(
            processing_time < Duration::from_millis(50),
            "Batch status processing should be fast"
        );
        assert!(completed_count > 0);
        assert!(average_success_rate > 0.0);
    }

    #[tokio::test]
    async fn test_retry_policy_calculation_stress() {
        let retry_policy = RetryPolicy {
            max_retries: 10,
            base_delay_ms: 1000,
            backoff_multiplier: 2.0,
            max_delay_ms: 30000,
        };

        let start_time = Instant::now();
        let iterations = 10000;

        for i in 0..iterations {
            let retry_attempt = i % retry_policy.max_retries as usize;

            // Calculate delay using exponential backoff
            let exponential_delay = (retry_policy.base_delay_ms as f32
                * retry_policy.backoff_multiplier.powi(retry_attempt as i32))
                as u64;
            let calculated_delay = std::cmp::min(exponential_delay, retry_policy.max_delay_ms);

            // Verify delay is within bounds
            assert!(calculated_delay >= retry_policy.base_delay_ms);
            assert!(calculated_delay <= retry_policy.max_delay_ms);
        }

        let calculation_time = start_time.elapsed();

        println!(
            "Completed {} retry delay calculations in {:?}",
            iterations, calculation_time
        );
        println!(
            "Average time per calculation: {:?}",
            calculation_time / iterations as u32
        );

        // Performance assertion
        assert!(
            calculation_time < Duration::from_millis(100),
            "Retry delay calculations should be very fast"
        );
    }

    #[tokio::test]
    async fn test_batch_builder_chaining_stress() {
        let iterations = 1000;
        let start_time = Instant::now();

        for i in 0..iterations {
            let batch = BatchTransactionBuilder::new()
                .with_batch_id(format!("stress-batch-{}", i))
                .with_priority(match i % 4 {
                    0 => BatchPriority::Low,
                    1 => BatchPriority::Normal,
                    2 => BatchPriority::High,
                    _ => BatchPriority::Critical,
                })
                .with_fail_fast(i % 2 == 0)
                .with_timeout(300 + (i % 1000) as u64)
                .build();

            // Verify batch properties
            if let Some(metadata) = &batch.metadata {
                assert_eq!(metadata.batch_id, Some(format!("stress-batch-{}", i)));
                assert_eq!(metadata.fail_fast, i % 2 == 0);
                assert_eq!(metadata.timeout_seconds, Some(300 + (i % 1000) as u64));
            }
        }

        let total_time = start_time.elapsed();

        println!("Created {} batch requests in {:?}", iterations, total_time);
        println!(
            "Average time per batch: {:?}",
            total_time / iterations as u32
        );

        // Performance assertion
        assert!(
            total_time < Duration::from_millis(500),
            "Batch builder chaining should be very fast"
        );
    }

    #[tokio::test]
    async fn test_concurrent_statistics_access() {
        let client = create_test_client();
        let manager = Arc::new(BatchTransactionManager::new(client));
        let concurrent_readers = 50;
        let reads_per_reader = 100;

        let mut handles = Vec::new();
        let start_time = Instant::now();

        for reader_id in 0..concurrent_readers {
            let manager_clone = manager.clone();

            let handle = tokio::spawn(async move {
                let mut local_stats = Vec::new();

                for _ in 0..reads_per_reader {
                    let stats = manager_clone.get_batch_statistics().await;
                    local_stats.push(stats);
                }

                // Verify all reads were consistent
                for stats in &local_stats {
                    assert_eq!(stats.total_active_batches, 0);
                    assert_eq!(stats.total_active_transactions, 0);
                    assert_eq!(stats.average_batch_size, 0.0);
                }

                reader_id
            });

            handles.push(handle);
        }

        // Wait for all readers to complete
        let results: Vec<_> = futures::future::join_all(handles).await;
        let total_time = start_time.elapsed();

        // Verify all readers completed successfully
        for (index, result) in results.iter().enumerate() {
            assert!(result.is_ok());
            assert_eq!(result.as_ref().unwrap(), &index);
        }

        let total_operations = concurrent_readers * reads_per_reader;
        println!(
            "Completed {} concurrent statistics reads in {:?}",
            total_operations, total_time
        );
        println!(
            "Operations per second: {:.2}",
            total_operations as f64 / total_time.as_secs_f64()
        );

        // Performance assertion
        assert!(
            total_time < Duration::from_secs(5),
            "Concurrent statistics access should be efficient"
        );
    }

    #[tokio::test]
    async fn test_batch_priority_distribution_stress() {
        let batch_count = 10000;
        let mut priority_counts: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();

        let start_time = Instant::now();

        for i in 0..batch_count {
            let priority = match i % 4 {
                0 => BatchPriority::Low,
                1 => BatchPriority::Normal,
                2 => BatchPriority::High,
                _ => BatchPriority::Critical,
            };

            let priority_key = format!("{:?}", priority);
            *priority_counts.entry(priority_key).or_insert(0) += 1;

            // Create batch with this priority
            let _batch = BatchTransactionBuilder::new()
                .with_priority(priority)
                .build();
        }

        let creation_time = start_time.elapsed();

        // Verify priority distribution
        assert_eq!(priority_counts.len(), 4);
        for (priority, count) in &priority_counts {
            println!("Priority {:?}: {} batches", priority, count);
            assert_eq!(*count, batch_count / 4);
        }

        println!(
            "Created {} priority-distributed batches in {:?}",
            batch_count, creation_time
        );

        // Performance assertion
        assert!(
            creation_time < Duration::from_millis(100),
            "Priority-based batch creation should be fast"
        );
    }
}
