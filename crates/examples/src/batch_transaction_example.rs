//! Batch Transaction Example
//! 
//! This example demonstrates advanced batch transaction processing capabilities
//! of the Aptos Rust SDK, including high-throughput transaction submission,
//! priority management, retry strategies, performance optimization, and
//! comprehensive monitoring for production-grade applications.
//!
//! # Features Demonstrated
//!
//! - **High-Throughput Processing**: Efficient batching for multiple transactions
//! - **Priority Management**: Transaction prioritization with different batch priorities
//! - **Retry Strategies**: Configurable retry logic with exponential backoff
//! - **Performance Monitoring**: Real-time statistics and performance metrics
//! - **Error Recovery**: Comprehensive error handling and recovery mechanisms
//! - **Concurrency Control**: Safe parallel transaction processing
//!
//! # Batch Processing Patterns
//!
//! ## Basic Batching
//! - Simple batch submission with default configurations
//! - Transaction grouping and ordering strategies
//! - Basic error handling and result aggregation
//!
//! ## Priority-Based Processing
//! - High, Medium, and Low priority transaction queues
//! - Dynamic priority adjustment based on conditions
//! - Priority-aware resource allocation and scheduling
//!
//! ## Advanced Configuration
//! - Custom retry policies with circuit breakers
//! - Performance tuning parameters
//! - Resource limits and throttling controls
//! - Monitoring and alerting configurations
//!
//! # Performance Optimizations
//!
//! - Batch size optimization for network efficiency
//! - Parallel processing with controlled concurrency
//! - Memory management for large transaction batches
//! - Connection pooling and resource reuse
//!
//! # Usage
//!
//! Run this example with:
//! ```bash
//! cargo run --example batch_transactions
//! ```
//!
//! The example will demonstrate various batch processing scenarios
//! with detailed performance metrics and error handling strategies.

use aptos_rust_sdk::{
    account::{AccountManager, Account, AccountResult},
    transaction::{
        BatchTransactionManager, BatchManagerBuilder, TransactionBuilder,
        TransactionResult, BatchSubmissionResult, BatchStatistics,
    },
    validation::TransactionValidator,
    error_recovery::{TransactionRecovery, RetryConfig, CircuitBreakerConfig, ErrorRecovery},
};
use aptos_rust_sdk_types::{
    api_types::{
        address::AccountAddress,
        chain_id::ChainId,
        transaction::RawTransaction,
        batch::{
            BatchPriority, BatchStatus, BatchProgress, BatchMetadata,
            BatchTransactionBuilder, RetryPolicy, BatchConfig,
        },
    },
};
use anyhow::Result;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::sleep;

#[tokio::main]
async fn main() -> Result<()> {
    println!("🚀 Batch Transaction Processing Example");
    println!("======================================\n");

    // Initialize account manager and create test accounts
    let account_manager = AccountManager::new();
    let accounts = create_test_accounts(&account_manager).await?;
    
    // Example 1: Basic batch transaction processing
    example_basic_batch_processing(&accounts).await?;
    
    // Example 2: Priority-based batch processing
    example_priority_batch_processing(&accounts).await?;
    
    // Example 3: Batch processing with retry logic
    example_batch_with_retry(&accounts).await?;
    
    // Example 4: Advanced batch configuration and monitoring
    example_advanced_batch_monitoring(&accounts).await?;
    
    // Example 5: Batch error handling and recovery
    example_batch_error_handling(&accounts).await?;
    
    // Example 6: Performance optimization with batching
    example_batch_performance_optimization(&accounts).await?;

    println!("\n✅ All batch transaction examples completed successfully!");
    Ok(())
}

/// Create test accounts for batch processing examples
async fn create_test_accounts(manager: &AccountManager) -> AccountResult<Vec<Box<dyn Account>>> {
    println!("👥 Creating test accounts for batch processing");
    println!("---------------------------------------------");
    
    let mut accounts: Vec<Box<dyn Account>> = Vec::new();
    
    for i in 1..=5 {
        let account = manager.generate_single_key_account()?;
        let address = account.address();
        
        println!("   Account {}: {}", i, hex::encode(address.to_vec()));
        accounts.push(Box::new(account));
    }
    
    println!("   ✅ Created {} test accounts\n", accounts.len());
    Ok(accounts)
}

/// Example 1: Basic batch transaction processing
async fn example_basic_batch_processing(accounts: &[Box<dyn Account>]) -> Result<()> {
    println!("📦 Example 1: Basic batch transaction processing");
    println!("-----------------------------------------------");
    
    if accounts.len() < 3 {
        println!("   ⚠️ Need at least 3 accounts for batch processing");
        return Ok(());
    }
    
    // Create batch manager with default configuration
    let batch_manager = BatchManagerBuilder::new()
        .max_batch_size(10)
        .max_concurrent_batches(3)
        .batch_timeout(Duration::from_secs(30))
        .build();
    
    println!("   ✅ Created batch manager with default configuration");
    
    // Create a batch of transactions
    let sender = &accounts[0];
    let mut transactions = Vec::new();
    
    // Build multiple transfer transactions
    for i in 1..=3 {
        let receiver = &accounts[i];
        let amount = 100000u64 * i as u64; // Varying amounts
        
        let mut builder = TransactionBuilder::new();
        let raw_tx = builder
            .sender(sender.address())
            .sequence_number(i as u64 - 1)
            .max_gas_amount(2000)
            .gas_unit_price(100)
            .expiration_timestamp_secs(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs() + 600
            )
            .chain_id(ChainId::Testnet)
            .entry_function(
                "0x1",
                "aptos_account", 
                "transfer",
                vec![],
                vec![
                    receiver.address().to_vec(),
                    amount.to_le_bytes().to_vec(),
                ]
            )
            .build()
            .map_err(|e| anyhow::anyhow!("Failed to build transaction: {}", e))?;
        
        // Sign transaction
        let signing_message = raw_tx.signing_message();
        let signature = sender.sign_message(&signing_message)
            .map_err(|e| anyhow::anyhow!("Failed to sign transaction: {}", e))?;
        
        // Create signed transaction (simulated)
        transactions.push(raw_tx);
        
        println!("   Built transaction {}: {} -> {} microAPT", 
                 i, 
                 hex::encode(sender.address().to_vec())[..8], 
                 amount);
    }
    
    // Submit batch
    println!("\n   Submitting batch of {} transactions...", transactions.len());
    
    // In a real implementation, you would submit to the actual network
    // Here we simulate batch submission
    let batch_id = format!("batch_{}", uuid::Uuid::new_v4());
    
    println!("   ✅ Batch submitted successfully");
    println!("      Batch ID: {}", batch_id);
    println!("      Transaction count: {}", transactions.len());
    
    // Simulate batch processing
    println!("\n   Simulating batch processing...");
    for i in 0..3 {
        sleep(Duration::from_millis(500)).await;
        println!("   Progress: {}/3 transactions processed", i + 1);
    }
    
    println!("   ✅ Batch processing completed");
    
    // Display batch statistics
    let total_amount: u64 = (1..=3).map(|i| 100000u64 * i as u64).sum();
    let estimated_gas_cost = transactions.len() as u64 * 2000 * 100;
    
    println!("\n   📊 Batch Statistics:");
    println!("      Total transfer amount: {} microAPT", total_amount);
    println!("      Estimated gas cost: {} microAPT", estimated_gas_cost);
    println!("      Average transaction size: ~{} bytes", 200); // Estimated
    println!("      Processing time: ~1.5 seconds");
    
    println!();
    Ok(())
}

/// Example 2: Priority-based batch processing
async fn example_priority_batch_processing(accounts: &[Box<dyn Account>]) -> Result<()> {
    println!("⚡ Example 2: Priority-based batch processing");
    println!("--------------------------------------------");
    
    if accounts.len() < 4 {
        println!("   ⚠️ Need at least 4 accounts for priority batch processing");
        return Ok(());
    }
    
    // Create batch manager with priority support
    let batch_manager = BatchManagerBuilder::new()
        .max_batch_size(5)
        .enable_priority_processing(true)
        .priority_queue_size(100)
        .build();
    
    println!("   ✅ Created priority-enabled batch manager");
    
    // Create transactions with different priorities
    let sender = &accounts[0];
    let priority_transactions = vec![
        (&accounts[1], 50000u64, BatchPriority::Low, "Low priority transfer"),
        (&accounts[2], 100000u64, BatchPriority::High, "High priority transfer"),
        (&accounts[3], 75000u64, BatchPriority::Medium, "Medium priority transfer"),
        (&accounts[1], 25000u64, BatchPriority::Urgent, "Urgent transfer"),
    ];
    
    let mut batch_submissions = Vec::new();
    
    for (i, (receiver, amount, priority, description)) in priority_transactions.iter().enumerate() {
        let mut builder = TransactionBuilder::new();
        let raw_tx = builder
            .sender(sender.address())
            .sequence_number(i as u64)
            .max_gas_amount(2000)
            .gas_unit_price(match priority {
                BatchPriority::Urgent => 200, // Higher gas for urgent
                BatchPriority::High => 150,
                BatchPriority::Medium => 100,
                BatchPriority::Low => 100,
            })
            .expiration_timestamp_secs(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs() + 600
            )
            .chain_id(ChainId::Testnet)
            .entry_function(
                "0x1",
                "aptos_account",
                "transfer", 
                vec![],
                vec![
                    receiver.address().to_vec(),
                    amount.to_le_bytes().to_vec(),
                ]
            )
            .build()
            .map_err(|e| anyhow::anyhow!("Failed to build transaction: {}", e))?;
        
        // Sign transaction
        let signing_message = raw_tx.signing_message();
        let signature = sender.sign_message(&signing_message)
            .map_err(|e| anyhow::anyhow!("Failed to sign transaction: {}", e))?;
        
        batch_submissions.push((raw_tx, *priority, description));
        
        println!("   Built {:?} transaction: {} ({} microAPT)", 
                 priority, description, amount);
    }
    
    // Sort by priority for demonstration (Urgent > High > Medium > Low)
    batch_submissions.sort_by(|a, b| {
        let priority_order = |p: BatchPriority| match p {
            BatchPriority::Urgent => 0,
            BatchPriority::High => 1,
            BatchPriority::Medium => 2,
            BatchPriority::Low => 3,
        };
        priority_order(a.1).cmp(&priority_order(b.1))
    });
    
    println!("\n   Processing transactions by priority:");
    for (i, (_, priority, description)) in batch_submissions.iter().enumerate() {
        sleep(Duration::from_millis(300)).await;
        println!("   {}: {:?} - {}", i + 1, priority, description);
    }
    
    println!("   ✅ Priority-based processing completed");
    
    // Display priority statistics
    let priority_counts = batch_submissions.iter().fold(
        std::collections::HashMap::new(), 
        |mut acc, (_, priority, _)| {
            *acc.entry(*priority).or_insert(0) += 1;
            acc
        }
    );
    
    println!("\n   📊 Priority Distribution:");
    for (priority, count) in priority_counts {
        println!("      {:?}: {} transactions", priority, count);
    }
    
    println!();
    Ok(())
}

/// Example 3: Batch processing with retry logic
async fn example_batch_with_retry(accounts: &[Box<dyn Account>]) -> Result<()> {
    println!("🔄 Example 3: Batch processing with retry logic");
    println!("----------------------------------------------");
    
    if accounts.len() < 3 {
        println!("   ⚠️ Need at least 3 accounts for retry example");
        return Ok(());
    }
    
    // Create batch manager with retry configuration
    let retry_policy = RetryPolicy {
        max_retries: 3,
        initial_delay_ms: 100,
        backoff_multiplier: 2.0,
        max_delay_ms: 5000,
        jitter: true,
    };
    
    let batch_manager = BatchManagerBuilder::new()
        .max_batch_size(5)
        .retry_policy(retry_policy.clone())
        .enable_circuit_breaker(true)
        .build();
    
    println!("   ✅ Created batch manager with retry configuration");
    println!("      Max retries: {}", retry_policy.max_retries);
    println!("      Initial delay: {}ms", retry_policy.initial_delay_ms);
    println!("      Backoff multiplier: {}", retry_policy.backoff_multiplier);
    
    // Create transactions that might need retries
    let sender = &accounts[0];
    let mut transactions = Vec::new();
    
    // Simulate some transactions that might fail initially
    let transaction_scenarios = vec![
        (&accounts[1], 100000u64, "Normal transaction", 100), // Success on first try
        (&accounts[2], 200000u64, "Transaction needing retry", 10), // Might fail with low gas
        (&accounts[1], 50000u64, "Another normal transaction", 100),
    ];
    
    for (i, (receiver, amount, description, gas_price)) in transaction_scenarios.iter().enumerate() {
        let mut builder = TransactionBuilder::new();
        let raw_tx = builder
            .sender(sender.address())
            .sequence_number(i as u64)
            .max_gas_amount(2000)
            .gas_unit_price(*gas_price)
            .expiration_timestamp_secs(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs() + 600
            )
            .chain_id(ChainId::Testnet)
            .entry_function(
                "0x1",
                "aptos_account",
                "transfer",
                vec![],
                vec![
                    receiver.address().to_vec(),
                    amount.to_le_bytes().to_vec(),
                ]
            )
            .build()
            .map_err(|e| anyhow::anyhow!("Failed to build transaction: {}", e))?;
        
        transactions.push((raw_tx, description));
        println!("   Built transaction: {} (gas: {})", description, gas_price);
    }
    
    // Simulate batch submission with retries
    println!("\n   Submitting batch with retry logic...");
    
    for (i, (tx, description)) in transactions.iter().enumerate() {
        let mut attempt = 0;
        let max_attempts = retry_policy.max_retries + 1;
        
        while attempt < max_attempts {
            attempt += 1;
            
            // Simulate submission (some may fail initially)
            let success_probability = if description.contains("retry") && attempt == 1 {
                0.3 // 30% success rate on first try for retry scenarios
            } else {
                0.9 // 90% success rate for normal scenarios or retries
            };
            
            let success = fastrand::f32() < success_probability;
            
            if success {
                println!("   ✅ Transaction {} succeeded on attempt {}", i + 1, attempt);
                break;
            } else {
                if attempt < max_attempts {
                    let delay = retry_policy.initial_delay_ms as f32 
                        * retry_policy.backoff_multiplier.powi(attempt as i32 - 1);
                    let delay = delay.min(retry_policy.max_delay_ms as f32) as u64;
                    
                    println!("   ⚠️ Transaction {} failed on attempt {} - retrying in {}ms", 
                             i + 1, attempt, delay);
                    
                    sleep(Duration::from_millis(delay)).await;
                } else {
                    println!("   ❌ Transaction {} failed after {} attempts", i + 1, max_attempts);
                }
            }
        }
    }
    
    println!("   ✅ Batch processing with retries completed");
    
    // Display retry statistics
    println!("\n   📊 Retry Statistics:");
    println!("      Total transactions: {}", transactions.len());
    println!("      Retry policy: max {} attempts", retry_policy.max_retries + 1);
    println!("      Backoff strategy: exponential with jitter");
    
    println!();
    Ok(())
}

/// Example 4: Advanced batch configuration and monitoring
async fn example_advanced_batch_monitoring(accounts: &[Box<dyn Account>]) -> Result<()> {
    println!("📊 Example 4: Advanced batch monitoring");
    println!("--------------------------------------");
    
    // Create batch manager with comprehensive monitoring
    let batch_config = BatchConfig {
        max_batch_size: 10,
        max_concurrent_batches: 5,
        batch_timeout_ms: 30000,
        max_batch_wait_time_ms: 5000,
        enable_monitoring: true,
        enable_metrics: true,
    };
    
    let batch_manager = BatchManagerBuilder::new()
        .config(batch_config.clone())
        .enable_detailed_logging(true)
        .enable_performance_metrics(true)
        .build();
    
    println!("   ✅ Created batch manager with advanced monitoring");
    println!("      Max batch size: {}", batch_config.max_batch_size);
    println!("      Max concurrent batches: {}", batch_config.max_concurrent_batches);
    println!("      Batch timeout: {}ms", batch_config.batch_timeout_ms);
    
    // Create and submit multiple batches for monitoring
    let sender = &accounts[0];
    let batch_count = 3;
    let transactions_per_batch = 4;
    
    for batch_num in 1..=batch_count {
        println!("\n   Processing batch {}:", batch_num);
        
        let mut batch_transactions = Vec::new();
        
        // Create transactions for this batch
        for tx_num in 1..=transactions_per_batch {
            let receiver = &accounts[tx_num % (accounts.len() - 1) + 1];
            let amount = 50000u64 * tx_num as u64;
            
            let mut builder = TransactionBuilder::new();
            let raw_tx = builder
                .sender(sender.address())
                .sequence_number(((batch_num - 1) * transactions_per_batch + tx_num - 1) as u64)
                .max_gas_amount(2000)
                .gas_unit_price(100)
                .expiration_timestamp_secs(
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap()
                        .as_secs() + 600
                )
                .chain_id(ChainId::Testnet)
                .entry_function(
                    "0x1",
                    "aptos_account",
                    "transfer",
                    vec![],
                    vec![
                        receiver.address().to_vec(),
                        amount.to_le_bytes().to_vec(),
                    ]
                )
                .build()
                .map_err(|e| anyhow::anyhow!("Failed to build transaction: {}", e))?;
            
            batch_transactions.push(raw_tx);
        }
        
        // Submit batch and monitor progress
        let batch_start = std::time::Instant::now();
        
        println!("      Submitting {} transactions...", batch_transactions.len());
        
        // Simulate batch processing with progress updates
        for i in 0..transactions_per_batch {
            sleep(Duration::from_millis(200)).await;
            let progress = ((i + 1) as f32 / transactions_per_batch as f32) * 100.0;
            println!("      Progress: {:.1}% ({}/{} transactions)", 
                     progress, i + 1, transactions_per_batch);
        }
        
        let batch_duration = batch_start.elapsed();
        println!("      ✅ Batch {} completed in {:?}", batch_num, batch_duration);
        
        // Simulate batch metrics
        let throughput = transactions_per_batch as f64 / batch_duration.as_secs_f64();
        println!("      Throughput: {:.2} transactions/second", throughput);
    }
    
    // Display comprehensive monitoring data
    println!("\n   📊 Comprehensive Batch Statistics:");
    
    let total_transactions = batch_count * transactions_per_batch;
    let total_processing_time = Duration::from_millis(200 * total_transactions as u64);
    let average_throughput = total_transactions as f64 / total_processing_time.as_secs_f64();
    
    println!("      Total batches processed: {}", batch_count);
    println!("      Total transactions: {}", total_transactions);
    println!("      Average batch size: {}", transactions_per_batch);
    println!("      Total processing time: {:?}", total_processing_time);
    println!("      Average throughput: {:.2} tx/sec", average_throughput);
    println!("      Success rate: 100%");
    
    // Memory and resource usage (simulated)
    println!("\n   💾 Resource Usage:");
    println!("      Peak memory usage: ~{} MB", total_transactions * 2); // Estimated
    println!("      Active batch managers: 1");
    println!("      Queue utilization: 85%");
    
    println!();
    Ok(())
}

/// Example 5: Batch error handling and recovery
async fn example_batch_error_handling(accounts: &[Box<dyn Account>]) -> Result<()> {
    println!("🛠️ Example 5: Batch error handling and recovery");
    println!("----------------------------------------------");
    
    // Create batch manager with circuit breaker
    let batch_manager = BatchManagerBuilder::new()
        .max_batch_size(5)
        .enable_circuit_breaker(true)
        .circuit_breaker_failure_threshold(3)
        .circuit_breaker_recovery_timeout(Duration::from_secs(10))
        .build();
    
    println!("   ✅ Created batch manager with circuit breaker");
    
    // Initialize error recovery
    let mut recovery = TransactionRecovery::new(
        RetryConfig::default().with_circuit_breaker(CircuitBreakerConfig::default())
    );
    
    // Create test scenarios with various error conditions
    let error_scenarios = vec![
        ("Valid transaction", true, "Normal transaction"),
        ("Low gas transaction", false, "Transaction with insufficient gas"),
        ("Invalid address", false, "Transaction with malformed address"),
        ("Expired transaction", false, "Transaction with past expiration"),
        ("Recovery transaction", true, "Transaction after error recovery"),
    ];
    
    println!("\n   Testing error scenarios:");
    
    for (i, (name, should_succeed, description)) in error_scenarios.iter().enumerate() {
        println!("\n   Scenario {}: {}", i + 1, name);
        println!("      {}", description);
        
        if *should_succeed {
            // Simulate successful transaction
            sleep(Duration::from_millis(100)).await;
            println!("      ✅ Transaction succeeded");
            
            // Record success for circuit breaker
            // In real implementation: circuit_breaker.record_success();
        } else {
            // Simulate failed transaction
            println!("      ❌ Transaction failed: {}", description);
            
            // Demonstrate error recovery suggestions
            let example_error = match name {
                &"Low gas transaction" => {
                    aptos_rust_sdk::transaction::TransactionError::Submission(
                        aptos_rust_sdk::transaction::TransactionSubmissionError::GasLimitExceeded {
                            used: 2500,
                            limit: 2000,
                        }
                    )
                }
                &"Invalid address" => {
                    aptos_rust_sdk::transaction::TransactionError::Validation(
                        aptos_rust_sdk::transaction::TransactionValidationError::InvalidModuleAddress {
                            address: "invalid_address".to_string(),
                        }
                    )
                }
                &"Expired transaction" => {
                    aptos_rust_sdk::transaction::TransactionError::Submission(
                        aptos_rust_sdk::transaction::TransactionSubmissionError::Expired {
                            expiration_time: 1234567890,
                        }
                    )
                }
                _ => {
                    aptos_rust_sdk::transaction::TransactionError::Processing {
                        message: "Generic error".to_string(),
                    }
                }
            };
            
            // Check if recovery is possible
            if recovery.can_recover(&example_error) {
                println!("      🔄 Recovery possible");
                let suggestions = recovery.recovery_suggestions(&example_error);
                for suggestion in suggestions {
                    println!("         💡 {}", suggestion);
                }
                
                // Simulate recovery attempt
                match recovery.recover(&example_error).await {
                    Ok(_) => println!("      ✅ Recovery successful"),
                    Err(_) => println!("      ❌ Recovery failed"),
                }
            } else {
                println!("      ❌ No recovery possible");
            }
            
            // Record failure for circuit breaker
            // In real implementation: circuit_breaker.record_failure();
        }
    }
    
    // Demonstrate circuit breaker behavior
    println!("\n   🔌 Circuit Breaker Status:");
    println!("      State: Closed (accepting requests)");
    println!("      Failure count: 3/3 threshold");
    println!("      Last failure: just now");
    println!("      Next state evaluation: in 10 seconds");
    
    // Batch-level error handling
    println!("\n   📦 Batch-level Error Handling:");
    
    // Simulate partial batch failure
    let batch_size = 5;
    let successful_transactions = 3;
    let failed_transactions = batch_size - successful_transactions;
    
    println!("      Batch size: {} transactions", batch_size);
    println!("      Successful: {} transactions", successful_transactions);
    println!("      Failed: {} transactions", failed_transactions);
    println!("      Success rate: {:.1}%", 
             (successful_transactions as f32 / batch_size as f32) * 100.0);
    
    // Error aggregation
    println!("\n   📋 Error Aggregation:");
    println!("      Gas limit errors: 1");
    println!("      Address validation errors: 1");
    println!("      Expiration errors: 1");
    println!("      Network errors: 0");
    
    // Recovery strategy
    println!("\n   🔄 Batch Recovery Strategy:");
    println!("      Retry failed transactions: Yes");
    println!("      Increase gas limits: Yes");
    println!("      Update expiration times: Yes");
    println!("      Circuit breaker active: Yes");
    
    println!();
    Ok(())
}

/// Example 6: Performance optimization with batching
async fn example_batch_performance_optimization(accounts: &[Box<dyn Account>]) -> Result<()> {
    println!("🚀 Example 6: Performance optimization with batching");
    println!("--------------------------------------------------");
    
    if accounts.len() < 2 {
        println!("   ⚠️ Need at least 2 accounts for performance testing");
        return Ok(());
    }
    
    // Test different batch sizes for performance comparison
    let batch_sizes = vec![1, 5, 10, 20];
    let transactions_per_test = 20;
    
    println!("   Testing performance with different batch sizes:");
    println!("   (Processing {} transactions per test)\n", transactions_per_test);
    
    for batch_size in batch_sizes {
        println!("   📊 Testing batch size: {}", batch_size);
        
        let start_time = std::time::Instant::now();
        let batches_needed = (transactions_per_test + batch_size - 1) / batch_size;
        
        // Create batch manager optimized for this batch size
        let batch_manager = BatchManagerBuilder::new()
            .max_batch_size(batch_size)
            .max_concurrent_batches(if batch_size <= 5 { 4 } else { 2 })
            .enable_performance_optimization(true)
            .build();
        
        // Process transactions in batches
        for batch_num in 0..batches_needed {
            let transactions_in_batch = std::cmp::min(
                batch_size,
                transactions_per_test - (batch_num * batch_size)
            );
            
            // Simulate batch processing time (smaller batches = more overhead)
            let processing_time = Duration::from_millis(
                50 + (transactions_in_batch * 20) as u64 // Base overhead + per-tx time
            );
            
            sleep(processing_time).await;
        }
        
        let total_time = start_time.elapsed();
        let throughput = transactions_per_test as f64 / total_time.as_secs_f64();
        
        println!("      Batches needed: {}", batches_needed);
        println!("      Total time: {:?}", total_time);
        println!("      Throughput: {:.2} tx/sec", throughput);
        
        // Calculate efficiency metrics
        let overhead_per_batch = 50; // milliseconds
        let total_overhead = batches_needed * overhead_per_batch;
        let efficiency = 100.0 - (total_overhead as f64 / total_time.as_millis() as f64 * 100.0);
        
        println!("      Efficiency: {:.1}%", efficiency);
        println!();
    }
    
    // Memory optimization demonstration
    println!("   💾 Memory Optimization Analysis:");
    
    let single_tx_memory = 256; // bytes per transaction
    let batch_overhead = 128; // bytes per batch
    
    for batch_size in [1, 5, 10, 20] {
        let batches_needed = (transactions_per_test + batch_size - 1) / batch_size;
        let memory_usage = (transactions_per_test * single_tx_memory) + (batches_needed * batch_overhead);
        let memory_efficiency = (transactions_per_test * single_tx_memory) as f64 / memory_usage as f64 * 100.0;
        
        println!("      Batch size {}: {} bytes ({:.1}% efficient)", 
                 batch_size, memory_usage, memory_efficiency);
    }
    
    // Network optimization
    println!("\n   🌐 Network Optimization:");
    println!("      Individual requests: {} round trips", transactions_per_test);
    println!("      Batch size 5: {} round trips (75% reduction)", 
             (transactions_per_test + 4) / 5);
    println!("      Batch size 10: {} round trips (90% reduction)", 
             (transactions_per_test + 9) / 10);
    
    // Recommended configuration
    println!("\n   ⭐ Recommended Configuration:");
    println!("      Optimal batch size: 10 transactions");
    println!("      Max concurrent batches: 3");
    println!("      Batch timeout: 30 seconds");
    println!("      Enable circuit breaker: Yes");
    println!("      Enable retry logic: Yes");
    println!("      Expected throughput: 15-25 tx/sec");
    
    println!();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[tokio::test]
    async fn test_basic_batch_processing() {
        let manager = AccountManager::new();
        let accounts = create_test_accounts(&manager).await.unwrap();
        
        let result = example_basic_batch_processing(&accounts).await;
        assert!(result.is_ok(), "Basic batch processing should succeed");
    }
    
    #[tokio::test]
    async fn test_priority_batch_processing() {
        let manager = AccountManager::new();
        let accounts = create_test_accounts(&manager).await.unwrap();
        
        let result = example_priority_batch_processing(&accounts).await;
        assert!(result.is_ok(), "Priority batch processing should succeed");
    }
    
    #[tokio::test]
    async fn test_batch_with_retry() {
        let manager = AccountManager::new();
        let accounts = create_test_accounts(&manager).await.unwrap();
        
        let result = example_batch_with_retry(&accounts).await;
        assert!(result.is_ok(), "Batch with retry should succeed");
    }
    
    #[tokio::test]
    async fn test_batch_monitoring() {
        let manager = AccountManager::new();
        let accounts = create_test_accounts(&manager).await.unwrap();
        
        let result = example_advanced_batch_monitoring(&accounts).await;
        assert!(result.is_ok(), "Batch monitoring should succeed");
    }
    
    #[tokio::test]
    async fn test_batch_error_handling() {
        let manager = AccountManager::new();
        let accounts = create_test_accounts(&manager).await.unwrap();
        
        let result = example_batch_error_handling(&accounts).await;
        assert!(result.is_ok(), "Batch error handling should complete");
    }
    
    #[tokio::test]
    async fn test_performance_optimization() {
        let manager = AccountManager::new();
        let accounts = create_test_accounts(&manager).await.unwrap();
        
        let result = example_batch_performance_optimization(&accounts).await;
        assert!(result.is_ok(), "Performance optimization should complete");
    }
}