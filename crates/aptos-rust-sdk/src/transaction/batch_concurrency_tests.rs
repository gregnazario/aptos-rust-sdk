//! Concurrency and race condition tests for batch transaction processing
//!
//! These tests validate thread safety and correct behavior under
//! concurrent access patterns.

#[cfg(test)]
mod concurrency_tests {
    use super::super::batch_manager::{BatchTransactionManager, BatchManagerBuilder};
    use crate::client::builder::AptosClientBuilder;
    use crate::client::config::AptosNetwork;
    use aptos_rust_sdk_types::api_types::batch::{
        BatchTransactionBuilder, BatchPriority, BatchConfig, RetryPolicy,
        BatchStatus, BatchStatusResponse, BatchProgress
    };
    use std::sync::{Arc, Mutex, atomic::{AtomicUsize, Ordering}};
    use std::time::{Duration, Instant};
    use std::collections::HashMap;

    /// Test helper to create a client
    fn create_test_client() -> crate::client::rest_api::AptosFullnodeClient {
        AptosClientBuilder::new(AptosNetwork::testnet()).build()
    }

    #[tokio::test]
    async fn test_concurrent_statistics_access() {
        let client = create_test_client();
        let manager = Arc::new(BatchTransactionManager::new(client));
        let concurrent_readers = 100;
        let reads_per_reader = 50;
        
        let success_counter = Arc::new(AtomicUsize::new(0));
        
        let start_time = Instant::now();
        
        let reader_tasks: Vec<_> = (0..concurrent_readers).map(|reader_id| {
            let manager_clone = manager.clone();
            let success_counter_clone = success_counter.clone();
            
            tokio::spawn(async move {
                let mut local_successes = 0;
                
                for read_id in 0..reads_per_reader {
                    let stats = manager_clone.get_batch_statistics().await;
                    // Verify statistics consistency
                    assert_eq!(stats.total_active_batches, 0);
                    assert_eq!(stats.total_active_transactions, 0);
                    assert_eq!(stats.average_batch_size, 0.0);
                    local_successes += 1;
                    
                    // Occasionally yield to encourage context switching
                    if read_id % 10 == 0 {
                        tokio::task::yield_now().await;
                    }
                }
                
                success_counter_clone.fetch_add(local_successes, Ordering::Relaxed);
                
                (reader_id, local_successes)
            })
        }).collect();
        
        // Wait for all readers to complete
        let results = futures::future::join_all(reader_tasks).await;
        let total_time = start_time.elapsed();
        
        // Analyze results
        let total_successes = success_counter.load(Ordering::Relaxed);
        let expected_operations = concurrent_readers * reads_per_reader;
        
        println!("=== Concurrent Statistics Access ===");
        println!("  Concurrent readers: {}", concurrent_readers);
        println!("  Reads per reader: {}", reads_per_reader);
        println!("  Total operations: {}", expected_operations);
        println!("  Successful reads: {}", total_successes);
        println!("  Total time: {:?}", total_time);
        println!("  Operations/sec: {:.2}", expected_operations as f64 / total_time.as_secs_f64());
        
        // Verify all operations completed
        assert_eq!(total_successes, expected_operations);
        assert!(total_successes > 0, "All reads should succeed");
        
        // Verify all tasks completed successfully
        for result in results {
            assert!(result.is_ok());
        }
    }

    #[tokio::test]
    async fn test_concurrent_batch_creation() {
        let concurrent_creators = 50;
        let batches_per_creator = 100;
        let batch_counter = Arc::new(AtomicUsize::new(0));
        let id_tracker = Arc::new(Mutex::new(HashMap::new()));
        
        let start_time = Instant::now();
        
        let creator_tasks: Vec<_> = (0..concurrent_creators).map(|creator_id| {
            let batch_counter_clone = batch_counter.clone();
            let id_tracker_clone = id_tracker.clone();
            
            tokio::spawn(async move {
                let mut created_batches = Vec::new();
                
                for batch_id in 0..batches_per_creator {
                    let batch_name = format!("concurrent-{}-{}", creator_id, batch_id);
                    
                    let batch = BatchTransactionBuilder::new()
                        .with_batch_id(batch_name.clone())
                        .with_priority(match batch_id % 4 {
                            0 => BatchPriority::Low,
                            1 => BatchPriority::Normal,
                            2 => BatchPriority::High,
                            _ => BatchPriority::Critical,
                        })
                        .with_fail_fast(batch_id % 2 == 0)
                        .with_timeout(300 + (batch_id % 600) as u64)
                        .build();
                    
                    // Verify batch properties
                    assert_eq!(batch.transaction_count(), 0);
                    assert!(batch.is_empty());
                    
                    if let Some(metadata) = &batch.metadata {
                        assert_eq!(metadata.batch_id, Some(batch_name.clone()));
                    }
                    
                    // Track unique batch IDs
                    {
                        let mut tracker = id_tracker_clone.lock().unwrap();
                        assert!(!tracker.contains_key(&batch_name), 
                               "Duplicate batch ID: {}", batch_name);
                        tracker.insert(batch_name.clone(), creator_id);
                    }
                    
                    created_batches.push(batch);
                    batch_counter_clone.fetch_add(1, Ordering::Relaxed);
                    
                    // Occasionally yield to encourage interleaving
                    if batch_id % 10 == 0 {
                        tokio::task::yield_now().await;
                    }
                }
                
                (creator_id, created_batches.len())
            })
        }).collect();
        
        // Wait for all creators to complete
        let results = futures::future::join_all(creator_tasks).await;
        let total_time = start_time.elapsed();
        
        // Analyze results
        let total_batches_created = batch_counter.load(Ordering::Relaxed);
        let expected_batches = concurrent_creators * batches_per_creator;
        let unique_ids = id_tracker.lock().unwrap().len();
        
        println!("=== Concurrent Batch Creation ===");
        println!("  Concurrent creators: {}", concurrent_creators);
        println!("  Batches per creator: {}", batches_per_creator);
        println!("  Expected batches: {}", expected_batches);
        println!("  Actual batches created: {}", total_batches_created);
        println!("  Unique batch IDs: {}", unique_ids);
        println!("  Total time: {:?}", total_time);
        println!("  Batches/sec: {:.2}", total_batches_created as f64 / total_time.as_secs_f64());
        
        // Verify batch creation consistency
        assert_eq!(total_batches_created, expected_batches);
        assert_eq!(unique_ids, expected_batches);
        
        // Verify all tasks completed successfully
        for result in results {
            assert!(result.is_ok());
            let (_, batches_created) = result.unwrap();
            assert_eq!(batches_created, batches_per_creator);
        }
    }

    #[tokio::test]
    async fn test_concurrent_manager_operations() {
        let client = create_test_client();
        let manager = Arc::new(BatchTransactionManager::new(client));
        let concurrent_workers = 20;
        let operations_per_worker = 50;
        
        let operation_counter = Arc::new(AtomicUsize::new(0));
        let start_time = Instant::now();
        
        let worker_tasks: Vec<_> = (0..concurrent_workers).map(|worker_id| {
            let manager_clone = manager.clone();
            let operation_counter_clone = operation_counter.clone();
            
            tokio::spawn(async move {
                let mut worker_operations = 0;
                
                for op_id in 0..operations_per_worker {
                    let operation_type = op_id % 4;
                    
                    match operation_type {
                        0 => {
                            // Get statistics
                            let stats = manager_clone.get_batch_statistics().await;
                            assert_eq!(stats.total_active_batches, 0);
                            worker_operations += 1;
                        },
                        1 => {
                            // Get configuration
                            let config = manager_clone.get_config();
                            assert!(config.auto_batching_enabled);
                            worker_operations += 1;
                        },
                        2 => {
                            // Create batch and verify
                            let batch = BatchTransactionBuilder::new()
                                .with_batch_id(format!("worker-{}-{}", worker_id, op_id))
                                .with_priority(BatchPriority::Normal)
                                .build();
                            assert_eq!(batch.transaction_count(), 0);
                            worker_operations += 1;
                        },
                        _ => {
                            // Mixed operation: stats + config + batch
                            let _stats = manager_clone.get_batch_statistics().await;
                            let _config = manager_clone.get_config();
                            let _batch = BatchTransactionBuilder::new()
                                .with_batch_id(format!("mixed-{}-{}", worker_id, op_id))
                                .build();
                            worker_operations += 1;
                        },
                    }
                    
                    operation_counter_clone.fetch_add(1, Ordering::Relaxed);
                    
                    // Yield occasionally to promote concurrency
                    if op_id % 5 == 0 {
                        tokio::task::yield_now().await;
                    }
                }
                
                (worker_id, worker_operations)
            })
        }).collect();
        
        // Wait for all workers to complete
        let results = futures::future::join_all(worker_tasks).await;
        let total_time = start_time.elapsed();
        
        // Analyze results
        let total_operations = operation_counter.load(Ordering::Relaxed);
        let expected_operations = concurrent_workers * operations_per_worker;
        
        println!("=== Concurrent Manager Operations ===");
        println!("  Concurrent workers: {}", concurrent_workers);
        println!("  Operations per worker: {}", operations_per_worker);
        println!("  Total operations: {}", total_operations);
        println!("  Total time: {:?}", total_time);
        println!("  Operations/sec: {:.2}", total_operations as f64 / total_time.as_secs_f64());
        
        // Verify operation consistency
        assert_eq!(total_operations, expected_operations);
        
        // Verify all workers completed successfully
        for result in results {
            assert!(result.is_ok());
            let (_, ops) = result.unwrap();
            assert_eq!(ops, operations_per_worker);
        }
    }

    #[tokio::test]
    async fn test_concurrent_status_monitoring() {
        let monitor_count = 30;
        let status_checks_per_monitor = 100;
        let status_counter = Arc::new(AtomicUsize::new(0));
        
        // Create various batch statuses to monitor
        let batch_statuses = Arc::new(vec![
            BatchStatusResponse {
                batch_id: "status-1".to_string(),
                status: BatchStatus::Processing,
                progress: BatchProgress {
                    total_transactions: 100,
                    submitted_transactions: 100,
                    confirmed_transactions: 50,
                    failed_transactions: 0,
                    completion_percentage: 50.0,
                },
                transaction_results: None,
                created_at: 1234567890,
                updated_at: 1234567900,
            },
            BatchStatusResponse {
                batch_id: "status-2".to_string(),
                status: BatchStatus::Completed,
                progress: BatchProgress {
                    total_transactions: 200,
                    submitted_transactions: 200,
                    confirmed_transactions: 200,
                    failed_transactions: 0,
                    completion_percentage: 100.0,
                },
                transaction_results: None,
                created_at: 1234567890,
                updated_at: 1234567910,
            },
            BatchStatusResponse {
                batch_id: "status-3".to_string(),
                status: BatchStatus::PartiallyCompleted,
                progress: BatchProgress {
                    total_transactions: 150,
                    submitted_transactions: 150,
                    confirmed_transactions: 120,
                    failed_transactions: 30,
                    completion_percentage: 100.0,
                },
                transaction_results: None,
                created_at: 1234567890,
                updated_at: 1234567920,
            },
        ]);
        
        let start_time = Instant::now();
        
        let monitor_tasks: Vec<_> = (0..monitor_count).map(|monitor_id| {
            let batch_statuses_clone = batch_statuses.clone();
            let status_counter_clone = status_counter.clone();
            
            tokio::spawn(async move {
                let mut checks_performed = 0;
                
                for check_id in 0..status_checks_per_monitor {
                    let status_index = check_id % batch_statuses_clone.len();
                    let status = &batch_statuses_clone[status_index];
                    
                    // Perform monitoring operations
                    let is_complete = status.is_complete();
                    let success_rate = status.success_rate();
                    
                    // Verify monitoring results
                    match status.status {
                        BatchStatus::Processing => assert!(!is_complete),
                        BatchStatus::Completed => assert!(is_complete),
                        BatchStatus::PartiallyCompleted => assert!(is_complete),
                        _ => {},
                    }
                    
                    assert!(success_rate >= 0.0);
                    assert!(success_rate <= 100.0);
                    
                    checks_performed += 1;
                    status_counter_clone.fetch_add(1, Ordering::Relaxed);
                    
                    // Yield to encourage concurrent access
                    if check_id % 10 == 0 {
                        tokio::task::yield_now().await;
                    }
                }
                
                (monitor_id, checks_performed)
            })
        }).collect();
        
        // Wait for all monitors to complete
        let results = futures::future::join_all(monitor_tasks).await;
        let total_time = start_time.elapsed();
        
        // Analyze results
        let total_checks = status_counter.load(Ordering::Relaxed);
        let expected_checks = monitor_count * status_checks_per_monitor;
        
        println!("=== Concurrent Status Monitoring ===");
        println!("  Concurrent monitors: {}", monitor_count);
        println!("  Checks per monitor: {}", status_checks_per_monitor);
        println!("  Total status checks: {}", total_checks);
        println!("  Total time: {:?}", total_time);
        println!("  Checks/sec: {:.2}", total_checks as f64 / total_time.as_secs_f64());
        
        // Verify monitoring consistency
        assert_eq!(total_checks, expected_checks);
        
        // Verify all monitors completed successfully
        for result in results {
            assert!(result.is_ok());
            let (_, checks) = result.unwrap();
            assert_eq!(checks, status_checks_per_monitor);
        }
    }

    #[tokio::test]
    async fn test_mixed_concurrent_workload() {
        let client = create_test_client();
        let manager = Arc::new(BatchTransactionManager::new(client));
        
        // Mix of different concurrent workloads
        let batch_creators = 10;
        let stats_readers = 15;
        let config_readers = 5;
        let operations_per_task = 20;
        
        let total_counter = Arc::new(AtomicUsize::new(0));
        let start_time = Instant::now();
        
        let mut all_tasks = Vec::new();
        
        // Batch creation tasks
        for creator_id in 0..batch_creators {
            let manager_clone = manager.clone();
            let counter_clone = total_counter.clone();
            
            let task = tokio::spawn(async move {
                for op in 0..operations_per_task {
                    let batch = BatchTransactionBuilder::new()
                        .with_batch_id(format!("mixed-creator-{}-{}", creator_id, op))
                        .with_priority(BatchPriority::Normal)
                        .build();
                    
                    assert_eq!(batch.transaction_count(), 0);
                    counter_clone.fetch_add(1, Ordering::Relaxed);
                    
                    if op % 5 == 0 {
                        tokio::task::yield_now().await;
                    }
                }
                ("creator", creator_id, operations_per_task)
            });
            all_tasks.push(task);
        }
        
        // Statistics reading tasks
        for reader_id in 0..stats_readers {
            let manager_clone = manager.clone();
            let counter_clone = total_counter.clone();
            
            let task = tokio::spawn(async move {
                for op in 0..operations_per_task {
                    let stats = manager_clone.get_batch_statistics().await;
                    assert_eq!(stats.total_active_batches, 0);
                    counter_clone.fetch_add(1, Ordering::Relaxed);
                    
                    if op % 3 == 0 {
                        tokio::task::yield_now().await;
                    }
                }
                ("stats_reader", reader_id, operations_per_task)
            });
            all_tasks.push(task);
        }
        
        // Configuration reading tasks
        for config_id in 0..config_readers {
            let manager_clone = manager.clone();
            let counter_clone = total_counter.clone();
            
            let task = tokio::spawn(async move {
                for op in 0..operations_per_task {
                    let config = manager_clone.get_config();
                    assert!(config.auto_batching_enabled);
                    counter_clone.fetch_add(1, Ordering::Relaxed);
                    
                    if op % 7 == 0 {
                        tokio::task::yield_now().await;
                    }
                }
                ("config_reader", config_id, operations_per_task)
            });
            all_tasks.push(task);
        }
        
        // Wait for all tasks to complete
        let results = futures::future::join_all(all_tasks).await;
        let total_time = start_time.elapsed();
        
        // Analyze results
        let total_operations = total_counter.load(Ordering::Relaxed);
        let expected_operations = (batch_creators + stats_readers + config_readers) * operations_per_task;
        
        // Count task types
        let mut task_type_counts = HashMap::new();
        for result in results {
            assert!(result.is_ok());
            let (task_type, _, ops) = result.unwrap();
            assert_eq!(ops, operations_per_task);
            *task_type_counts.entry(task_type).or_insert(0) += 1;
        }
        
        println!("=== Mixed Concurrent Workload ===");
        println!("  Task distribution:");
        for (task_type, count) in task_type_counts {
            println!("    {}: {} tasks", task_type, count);
        }
        println!("  Total operations: {}", total_operations);
        println!("  Expected operations: {}", expected_operations);
        println!("  Total time: {:?}", total_time);
        println!("  Operations/sec: {:.2}", total_operations as f64 / total_time.as_secs_f64());
        
        // Verify workload consistency
        assert_eq!(total_operations, expected_operations);
    }

    #[tokio::test]
    async fn test_resource_contention_simulation() {
        let client = create_test_client();
        let manager = Arc::new(BatchTransactionManager::new(client));
        let contending_tasks = 100;
        let rapid_operations = 10;
        
        let success_counter = Arc::new(AtomicUsize::new(0));
        let contention_counter = Arc::new(AtomicUsize::new(0));
        
        let start_time = Instant::now();
        
        // Create tasks that all try to access resources rapidly
        let contention_tasks: Vec<_> = (0..contending_tasks).map(|task_id| {
            let manager_clone = manager.clone();
            let success_clone = success_counter.clone();
            let contention_clone = contention_counter.clone();
            
            tokio::spawn(async move {
                let task_start = Instant::now();
                
                // Rapid-fire operations to create contention
                for op in 0..rapid_operations {
                    let op_start = Instant::now();
                    
                    // Mix of operations that might contend
                    match op % 3 {
                        0 => {
                            let _stats = manager_clone.get_batch_statistics().await;
                            success_clone.fetch_add(1, Ordering::Relaxed);
                        },
                        1 => {
                            let _config = manager_clone.get_config();
                            success_clone.fetch_add(1, Ordering::Relaxed);
                        },
                        _ => {
                            let _batch = BatchTransactionBuilder::new()
                                .with_batch_id(format!("contention-{}-{}", task_id, op))
                                .build();
                            success_clone.fetch_add(1, Ordering::Relaxed);
                        },
                    }
                    
                    let op_time = op_start.elapsed();
                    if op_time > Duration::from_millis(10) {
                        contention_clone.fetch_add(1, Ordering::Relaxed);
                    }
                }
                
                let task_time = task_start.elapsed();
                (task_id, task_time)
            })
        }).collect();
        
        // Wait for all contending tasks
        let results = futures::future::join_all(contention_tasks).await;
        let total_time = start_time.elapsed();
        
        // Analyze contention results
        let total_successes = success_counter.load(Ordering::Relaxed);
        let contentions_detected = contention_counter.load(Ordering::Relaxed);
        let expected_operations = contending_tasks * rapid_operations;
        
        let mut min_task_time = Duration::MAX;
        let mut max_task_time = Duration::ZERO;
        let mut total_task_time = Duration::ZERO;
        
        for result in results {
            assert!(result.is_ok());
            let (_, task_time) = result.unwrap();
            min_task_time = min_task_time.min(task_time);
            max_task_time = max_task_time.max(task_time);
            total_task_time += task_time;
        }
        
        let avg_task_time = total_task_time / contending_tasks as u32;
        
        println!("=== Resource Contention Simulation ===");
        println!("  Contending tasks: {}", contending_tasks);
        println!("  Operations per task: {}", rapid_operations);
        println!("  Successful operations: {}", total_successes);
        println!("  Expected operations: {}", expected_operations);
        println!("  Slow operations detected: {}", contentions_detected);
        println!("  Wall clock time: {:?}", total_time);
        println!("  Min task time: {:?}", min_task_time);
        println!("  Max task time: {:?}", max_task_time);
        println!("  Avg task time: {:?}", avg_task_time);
        
        // Verify all operations completed
        assert_eq!(total_successes, expected_operations);
        
        // Contention is acceptable as long as operations complete
        println!("  Contention rate: {:.2}%", 
                (contentions_detected as f64 / expected_operations as f64) * 100.0);
    }
}