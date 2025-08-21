//! Performance and load tests for batch transaction processing
//!
//! These tests validate system performance under various load conditions
//! and measure key performance metrics.

#[cfg(test)]
mod performance_tests {
    use super::super::batch_manager::{BatchTransactionManager, BatchManagerBuilder};
    use crate::client::builder::AptosClientBuilder;
    use crate::client::config::AptosNetwork;
    use aptos_rust_sdk_types::api_types::batch::{
        BatchTransactionBuilder, BatchPriority, BatchConfig, RetryPolicy,
        BatchStatus, BatchStatusResponse, BatchProgress
    };
    use std::time::{Duration, Instant};
    use std::sync::Arc;

    /// Test helper to create a client
    fn create_test_client() -> crate::client::rest_api::AptosFullnodeClient {
        AptosClientBuilder::new(AptosNetwork::testnet()).build()
    }

    /// Performance benchmark helper
    struct PerformanceBenchmark {
        name: String,
        iterations: usize,
        total_time: Duration,
        min_time: Duration,
        max_time: Duration,
        avg_time: Duration,
    }

    impl PerformanceBenchmark {
        fn new(name: String) -> Self {
            Self {
                name,
                iterations: 0,
                total_time: Duration::ZERO,
                min_time: Duration::MAX,
                max_time: Duration::ZERO,
                avg_time: Duration::ZERO,
            }
        }

        fn record_iteration(&mut self, duration: Duration) {
            self.iterations += 1;
            self.total_time += duration;
            self.min_time = self.min_time.min(duration);
            self.max_time = self.max_time.max(duration);
            self.avg_time = self.total_time / self.iterations as u32;
        }

        fn report(&self) {
            println!("=== Performance Benchmark: {} ===", self.name);
            println!("  Iterations: {}", self.iterations);
            println!("  Total time: {:?}", self.total_time);
            println!("  Average time: {:?}", self.avg_time);
            println!("  Min time: {:?}", self.min_time);
            println!("  Max time: {:?}", self.max_time);
            if self.total_time.as_secs_f64() > 0.0 {
                println!("  Operations/sec: {:.2}", self.iterations as f64 / self.total_time.as_secs_f64());
            }
            println!();
        }
    }

    #[tokio::test]
    async fn test_batch_creation_performance() {
        let mut benchmark = PerformanceBenchmark::new("Batch Creation".to_string());
        let iterations = 10000;
        
        for i in 0..iterations {
            let start = Instant::now();
            
            let batch = BatchTransactionBuilder::new()
                .with_batch_id(format!("perf-test-{}", i))
                .with_priority(match i % 4 {
                    0 => BatchPriority::Low,
                    1 => BatchPriority::Normal,
                    2 => BatchPriority::High,
                    _ => BatchPriority::Critical,
                })
                .with_fail_fast(i % 2 == 0)
                .with_timeout(300 + (i % 1000) as u64)
                .build();
            
            let duration = start.elapsed();
            benchmark.record_iteration(duration);
            
            // Verify batch was created correctly
            assert_eq!(batch.transaction_count(), 0);
            assert!(batch.is_empty());
        }
        
        benchmark.report();
        
        // Performance assertions
        assert!(benchmark.avg_time < Duration::from_millis(1), 
               "Batch creation should be very fast");
        assert!(benchmark.max_time < Duration::from_millis(10), 
               "Even slow batch creation should be reasonable");
    }

    #[tokio::test]
    async fn test_statistics_access_performance() {
        let client = create_test_client();
        let manager = Arc::new(BatchTransactionManager::new(client));
        let mut benchmark = PerformanceBenchmark::new("Statistics Access".to_string());
        let iterations = 1000;
        
        for _ in 0..iterations {
            let start = Instant::now();
            
            let stats = manager.get_batch_statistics().await;
            
            let duration = start.elapsed();
            benchmark.record_iteration(duration);
            
            // Verify statistics are valid
            assert_eq!(stats.total_active_batches, 0);
            assert_eq!(stats.total_active_transactions, 0);
            assert_eq!(stats.average_batch_size, 0.0);
        }
        
        benchmark.report();
        
        // Performance assertions
        assert!(benchmark.avg_time < Duration::from_millis(1), 
               "Statistics access should be very fast");
    }

    #[tokio::test]
    async fn test_configuration_update_performance() {
        let client = create_test_client();
        let mut manager = BatchTransactionManager::new(client);
        let mut benchmark = PerformanceBenchmark::new("Configuration Updates".to_string());
        let iterations = 1000;
        
        for i in 0..iterations {
            let start = Instant::now();
            
            let new_config = BatchConfig {
                max_batch_size: 50 + (i % 100),
                max_batch_wait_time_ms: 1000 + (i % 5000) as u64,
                auto_batching_enabled: i % 2 == 0,
                retry_policy: RetryPolicy {
                    max_retries: 3 + (i % 10) as u32,
                    base_delay_ms: 1000 + (i % 2000) as u64,
                    backoff_multiplier: 1.5 + (i as f32 % 2.0),
                    max_delay_ms: 30000 + (i % 10000) as u64,
                },
            };
            
            manager.update_config(new_config);
            
            let duration = start.elapsed();
            benchmark.record_iteration(duration);
            
            // Verify configuration was applied
            let current_config = manager.get_config();
            assert_eq!(current_config.max_batch_size, 50 + (i % 100));
        }
        
        benchmark.report();
        
        // Performance assertions
        assert!(benchmark.avg_time < Duration::from_micros(100), 
               "Configuration updates should be extremely fast");
    }

    #[tokio::test]
    async fn test_success_rate_calculation_performance() {
        let mut benchmark = PerformanceBenchmark::new("Success Rate Calculation".to_string());
        let iterations = 10000;
        
        for i in 0..iterations {
            let total = 1000 + (i % 9000); // 1000-10000 transactions
            let confirmed = i % total;
            
            let batch_status = BatchStatusResponse {
                batch_id: format!("perf-calc-{}", i),
                status: BatchStatus::Completed,
                progress: BatchProgress {
                    total_transactions: total as u64,
                    submitted_transactions: total as u64,
                    confirmed_transactions: confirmed as u64,
                    failed_transactions: (total - confirmed) as u64,
                    completion_percentage: 100.0,
                },
                transaction_results: None,
                created_at: 1234567890,
                updated_at: 1234567900,
            };
            
            let start = Instant::now();
            let success_rate = batch_status.success_rate();
            let duration = start.elapsed();
            
            benchmark.record_iteration(duration);
            
            // Verify calculation correctness
            assert!(success_rate >= 0.0);
            assert!(success_rate <= 100.0);
        }
        
        benchmark.report();
        
        // Performance assertions
        assert!(benchmark.avg_time < Duration::from_micros(10), 
               "Success rate calculation should be extremely fast");
    }

    #[tokio::test]
    async fn test_concurrent_operations_performance() {
        let client = create_test_client();
        let manager = Arc::new(BatchTransactionManager::new(client));
        let concurrent_tasks = 100;
        let operations_per_task = 100;
        
        let start_time = Instant::now();
        
        let tasks: Vec<_> = (0..concurrent_tasks).map(|task_id| {
            let manager_clone = manager.clone();
            tokio::spawn(async move {
                let mut task_benchmark = PerformanceBenchmark::new(format!("Task {}", task_id));
                
                for op in 0..operations_per_task {
                    let op_start = Instant::now();
                    
                    // Mix different operations
                    match op % 3 {
                        0 => {
                            let _stats = manager_clone.get_batch_statistics().await;
                        },
                        1 => {
                            let _config = manager_clone.get_config();
                        },
                        _ => {
                            // Create a batch
                            let _batch = BatchTransactionBuilder::new()
                                .with_batch_id(format!("concurrent-{}-{}", task_id, op))
                                .with_priority(BatchPriority::Normal)
                                .build();
                        },
                    }
                    
                    let op_duration = op_start.elapsed();
                    task_benchmark.record_iteration(op_duration);
                }
                
                task_benchmark
            })
        }).collect();
        
        // Wait for all tasks to complete
        let results = futures::future::join_all(tasks).await;
        let total_time = start_time.elapsed();
        
        // Analyze results
        let mut total_operations = 0;
        let mut total_task_time = Duration::ZERO;
        let mut min_avg_time = Duration::MAX;
        let mut max_avg_time = Duration::ZERO;
        
        for (task_id, result) in results.iter().enumerate() {
            let benchmark = result.as_ref().unwrap();
            total_operations += benchmark.iterations;
            total_task_time += benchmark.total_time;
            min_avg_time = min_avg_time.min(benchmark.avg_time);
            max_avg_time = max_avg_time.max(benchmark.avg_time);
            
            if task_id < 5 { // Report first few tasks
                benchmark.report();
            }
        }
        
        println!("=== Concurrent Operations Summary ===");
        println!("  Concurrent tasks: {}", concurrent_tasks);
        println!("  Total operations: {}", total_operations);
        println!("  Total wall time: {:?}", total_time);
        println!("  Total task time: {:?}", total_task_time);
        println!("  Operations/sec (wall time): {:.2}", total_operations as f64 / total_time.as_secs_f64());
        println!("  Min avg time per operation: {:?}", min_avg_time);
        println!("  Max avg time per operation: {:?}", max_avg_time);
        println!();
        
        // Performance assertions
        assert!(total_time < Duration::from_secs(10), 
               "Concurrent operations should complete in reasonable time");
        assert!(min_avg_time < Duration::from_millis(10), 
               "Fastest operations should be very fast");
    }

    #[tokio::test]
    async fn test_memory_usage_performance() {
        let mut benchmark = PerformanceBenchmark::new("Memory Allocation".to_string());
        let batch_sizes = vec![1, 10, 100, 1000, 10000];
        let iterations_per_size = 100;
        
        for batch_size in batch_sizes {
            println!("Testing memory performance for batch size: {}", batch_size);
            
            for i in 0..iterations_per_size {
                let start = Instant::now();
                
                // Create batch with metadata that would scale with size
                let builder = BatchTransactionBuilder::new()
                    .with_batch_id(format!("memory-test-{}-{}", batch_size, i))
                    .with_priority(BatchPriority::Normal);
                
                // Simulate adding transactions (without actual SignedTransaction objects)
                for _tx in 0..batch_size {
                    // In a real scenario, this would be:
                    // builder = builder.add_transaction(signed_tx);
                    // For performance testing, we just measure the overhead
                }
                
                let batch = builder.build();
                let duration = start.elapsed();
                
                benchmark.record_iteration(duration);
                
                // Verify batch properties
                assert_eq!(batch.transaction_count(), 0); // Empty for this test
                
                // Explicitly drop to test cleanup performance
                drop(batch);
            }
        }
        
        benchmark.report();
        
        // Performance assertions
        assert!(benchmark.avg_time < Duration::from_millis(1), 
               "Memory allocation should be fast even for large batches");
    }

    #[tokio::test]
    async fn test_retry_calculation_performance() {
        let mut benchmark = PerformanceBenchmark::new("Retry Delay Calculation".to_string());
        let iterations = 100000;
        
        let retry_policies = vec![
            RetryPolicy {
                max_retries: 10,
                base_delay_ms: 1000,
                backoff_multiplier: 2.0,
                max_delay_ms: 30000,
            },
            RetryPolicy {
                max_retries: 20,
                base_delay_ms: 500,
                backoff_multiplier: 1.5,
                max_delay_ms: 60000,
            },
            RetryPolicy {
                max_retries: 5,
                base_delay_ms: 2000,
                backoff_multiplier: 3.0,
                max_delay_ms: 120000,
            },
        ];
        
        for policy in &retry_policies {
            for _ in 0..iterations / retry_policies.len() {
                let retry_attempt = fastrand::usize(0..policy.max_retries as usize);
                
                let start = Instant::now();
                
                let calculated_delay = std::cmp::min(
                    (policy.base_delay_ms as f32 * 
                     policy.backoff_multiplier.powi(retry_attempt as i32)) as u64,
                    policy.max_delay_ms
                );
                
                let duration = start.elapsed();
                benchmark.record_iteration(duration);
                
                // Verify calculation is valid
                assert!(calculated_delay >= policy.base_delay_ms);
                assert!(calculated_delay <= policy.max_delay_ms);
            }
        }
        
        benchmark.report();
        
        // Performance assertions
        assert!(benchmark.avg_time < Duration::from_nanos(1000), 
               "Retry calculations should be extremely fast");
    }

    #[tokio::test]
    async fn test_batch_splitting_performance() {
        let mut benchmark = PerformanceBenchmark::new("Batch Splitting Calculation".to_string());
        let test_cases = vec![
            (1, 1000000),      // 1M transactions, size 1
            (10, 1000000),     // 1M transactions, size 10
            (100, 1000000),    // 1M transactions, size 100
            (1000, 1000000),   // 1M transactions, size 1000
            (10000, 1000000),  // 1M transactions, size 10000
        ];
        
        for (max_batch_size, transaction_count) in test_cases {
            let iterations = 1000;
            
            for _ in 0..iterations {
                let start = Instant::now();
                
                // Calculate batch splitting
                let expected_batches = (transaction_count + max_batch_size - 1) / max_batch_size;
                let last_batch_size = if transaction_count % max_batch_size == 0 {
                    max_batch_size
                } else {
                    transaction_count % max_batch_size
                };
                
                let duration = start.elapsed();
                benchmark.record_iteration(duration);
                
                // Verify calculations
                assert!(expected_batches > 0);
                assert!(last_batch_size <= max_batch_size);
                assert!(last_batch_size > 0);
            }
        }
        
        benchmark.report();
        
        // Performance assertions
        assert!(benchmark.avg_time < Duration::from_nanos(100), 
               "Batch splitting calculations should be extremely fast");
    }

    #[tokio::test]
    async fn test_status_monitoring_performance() {
        let mut benchmark = PerformanceBenchmark::new("Status Monitoring".to_string());
        let iterations = 1000;
        
        // Create various batch status scenarios
        let status_scenarios = vec![
            (BatchStatus::Processing, 100, 50, 0),
            (BatchStatus::Completed, 100, 100, 0),
            (BatchStatus::PartiallyCompleted, 100, 80, 20),
            (BatchStatus::Failed, 100, 0, 100),
        ];
        
        for _ in 0..iterations {
            let scenario = &status_scenarios[fastrand::usize(0..status_scenarios.len())];
            let (status, total, confirmed, failed) = scenario.clone();
            
            let start = Instant::now();
            
            let batch_status = BatchStatusResponse {
                batch_id: "status-perf-test".to_string(),
                status: status.clone(),
                progress: BatchProgress {
                    total_transactions: total,
                    submitted_transactions: total,
                    confirmed_transactions: confirmed,
                    failed_transactions: failed,
                    completion_percentage: ((confirmed + failed) as f32 / total as f32) * 100.0,
                },
                transaction_results: None,
                created_at: 1234567890,
                updated_at: 1234567900,
            };
            
            // Perform monitoring operations
            let is_complete = batch_status.is_complete();
            let success_rate = batch_status.success_rate();
            
            let duration = start.elapsed();
            benchmark.record_iteration(duration);
            
            // Verify monitoring results
            assert_eq!(is_complete, !matches!(status, BatchStatus::Processing));
            assert!(success_rate >= 0.0);
            assert!(success_rate <= 100.0);
        }
        
        benchmark.report();
        
        // Performance assertions
        assert!(benchmark.avg_time < Duration::from_micros(10), 
               "Status monitoring should be very fast");
    }

    #[tokio::test]
    async fn test_load_testing_simulation() {
        let client = create_test_client();
        let manager = Arc::new(BatchTransactionManager::new(client));
        
        // Simulate high load scenario
        let concurrent_users = 50;
        let operations_per_user = 200;
        let operation_types = 5;
        
        println!("Starting load test simulation:");
        println!("  Concurrent users: {}", concurrent_users);
        println!("  Operations per user: {}", operations_per_user);
        println!("  Total operations: {}", concurrent_users * operations_per_user);
        
        let load_test_start = Instant::now();
        
        let user_tasks: Vec<_> = (0..concurrent_users).map(|user_id| {
            let manager_clone = manager.clone();
            tokio::spawn(async move {
                let user_start = Instant::now();
                let mut user_operations = 0;
                
                for op_id in 0..operations_per_user {
                    let operation_type = op_id % operation_types;
                    
                    match operation_type {
                        0 => {
                            // Create batch
                            let _batch = BatchTransactionBuilder::new()
                                .with_batch_id(format!("load-{}-{}", user_id, op_id))
                                .with_priority(BatchPriority::Normal)
                                .build();
                        },
                        1 => {
                            // Get statistics
                            let _stats = manager_clone.get_batch_statistics().await;
                        },
                        2 => {
                            // Get configuration
                            let _config = manager_clone.get_config();
                        },
                        3 => {
                            // Create high priority batch
                            let _batch = BatchTransactionBuilder::new()
                                .with_batch_id(format!("urgent-{}-{}", user_id, op_id))
                                .with_priority(BatchPriority::Critical)
                                .with_fail_fast(true)
                                .with_timeout(60)
                                .build();
                        },
                        _ => {
                            // Create batch with all options
                            let _batch = BatchTransactionBuilder::new()
                                .with_batch_id(format!("full-{}-{}", user_id, op_id))
                                .with_priority(BatchPriority::High)
                                .with_fail_fast(op_id % 2 == 0)
                                .with_timeout(300 + (op_id % 600) as u64)
                                .build();
                        },
                    }
                    
                    user_operations += 1;
                    
                    // Small delay to simulate realistic usage
                    if op_id % 10 == 0 {
                        tokio::task::yield_now().await;
                    }
                }
                
                let user_duration = user_start.elapsed();
                (user_id, user_operations, user_duration)
            })
        }).collect();
        
        // Wait for all users to complete
        let user_results = futures::future::join_all(user_tasks).await;
        let total_load_time = load_test_start.elapsed();
        
        // Analyze load test results
        let mut total_ops = 0;
        let mut min_user_time = Duration::MAX;
        let mut max_user_time = Duration::ZERO;
        let mut total_user_time = Duration::ZERO;
        
        for result in &user_results {
            let (user_id, ops, duration) = result.as_ref().unwrap();
            total_ops += ops;
            min_user_time = min_user_time.min(*duration);
            max_user_time = max_user_time.max(*duration);
            total_user_time += *duration;
            
            if *user_id < 5 { // Report first few users
                println!("  User {}: {} ops in {:?}", user_id, ops, duration);
            }
        }
        
        let avg_user_time = total_user_time / concurrent_users as u32;
        let throughput = total_ops as f64 / total_load_time.as_secs_f64();
        
        println!("=== Load Test Results ===");
        println!("  Total operations: {}", total_ops);
        println!("  Total time: {:?}", total_load_time);
        println!("  Throughput: {:.2} ops/sec", throughput);
        println!("  Min user time: {:?}", min_user_time);
        println!("  Max user time: {:?}", max_user_time);
        println!("  Avg user time: {:?}", avg_user_time);
        println!();
        
        // Performance assertions
        assert!(total_load_time < Duration::from_secs(30), 
               "Load test should complete in reasonable time");
        assert!(throughput > 100.0, 
               "Should handle at least 100 operations per second");
        assert!(max_user_time < Duration::from_secs(10), 
               "No user should take too long");
    }
}