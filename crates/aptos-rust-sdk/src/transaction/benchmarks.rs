//! Performance benchmarks for transaction builder
//!
//! These tests measure the performance characteristics of the transaction builder
//! to ensure it meets performance requirements.

#[cfg(test)]
mod tests {
    use super::super::{FluentTransactionBuilder, IntoTransactionArgument, TransactionBuilder};
    use crate::account::{Account, AccountManager};
    use aptos_rust_sdk_types::api_types::{
        address::AccountAddress, chain_id::ChainId, transaction::GenerateSigningMessage,
    };
    use std::time::Instant;

    #[test]
    fn benchmark_transaction_creation_performance() {
        println!("📊 Benchmarking transaction creation performance");

        let manager = AccountManager::new();
        let sender = manager.generate_single_key_account().unwrap();
        let recipient = manager.generate_single_key_account().unwrap();

        let iterations = 10_000;
        let start_time = Instant::now();

        for i in 0..iterations {
            let _tx = TransactionBuilder::with_defaults(ChainId::Testnet)
                .sender(sender.address())
                .sequence_number(i as u64)
                .transfer(recipient.address(), 1_000_000)
                .unwrap()
                .build()
                .unwrap();
        }

        let duration = start_time.elapsed();
        let avg_time = duration / iterations as u32;
        let throughput = iterations as f64 / duration.as_secs_f64();

        println!("✅ Transaction creation performance:");
        println!("   Iterations: {}", iterations);
        println!("   Total time: {:?}", duration);
        println!("   Average time per transaction: {:?}", avg_time);
        println!("   Throughput: {:.2} transactions/second", throughput);

        // Performance assertions
        assert!(
            avg_time.as_micros() < 1000,
            "Transaction creation should be under 1ms"
        );
        assert!(
            throughput > 1000.0,
            "Should create at least 1000 transactions/second"
        );
    }

    #[test]
    fn benchmark_signing_performance() {
        println!("📊 Benchmarking transaction signing performance");

        let manager = AccountManager::new();
        let account = manager.generate_single_key_account().unwrap();
        let recipient = manager.generate_single_key_account().unwrap();

        // Pre-create transactions
        let iterations = 5_000;
        let mut transactions = Vec::with_capacity(iterations);

        for i in 0..iterations {
            let tx = TransactionBuilder::with_defaults(ChainId::Testnet)
                .sender(account.address())
                .sequence_number(i as u64)
                .transfer(recipient.address(), 1_000_000)
                .unwrap()
                .build()
                .unwrap();
            transactions.push(tx);
        }

        // Benchmark signing
        let start_time = Instant::now();
        let mut signatures = Vec::with_capacity(iterations);

        for tx in &transactions {
            let signing_msg = tx.generate_signing_message().unwrap();
            let signature = account.sign_message(&signing_msg).unwrap();
            signatures.push(signature);
        }

        let duration = start_time.elapsed();
        let avg_time = duration / iterations as u32;
        let throughput = iterations as f64 / duration.as_secs_f64();

        println!("✅ Transaction signing performance:");
        println!("   Iterations: {}", iterations);
        println!("   Total time: {:?}", duration);
        println!("   Average time per signature: {:?}", avg_time);
        println!("   Throughput: {:.2} signatures/second", throughput);

        assert_eq!(signatures.len(), iterations);
        assert!(avg_time.as_micros() < 5000, "Signing should be under 5ms");
        assert!(
            throughput > 200.0,
            "Should sign at least 200 transactions/second"
        );
    }

    #[test]
    fn benchmark_batch_processing() {
        println!("📊 Benchmarking batch transaction processing");

        let manager = AccountManager::new();
        let sender = manager.generate_single_key_account().unwrap();

        let batch_sizes = vec![100, 500, 1000, 5000];

        for batch_size in batch_sizes {
            println!("   Testing batch size: {}", batch_size);

            let start_time = Instant::now();
            let mut batch_transactions = Vec::with_capacity(batch_size);

            for i in 0..batch_size {
                let recipient = manager.generate_single_key_account().unwrap();

                let tx = TransactionBuilder::with_defaults(ChainId::Testnet)
                    .sender(sender.address())
                    .sequence_number(i as u64)
                    .transfer(recipient.address(), 1_000_000 + i as u64)
                    .unwrap()
                    .build()
                    .unwrap();

                // Sign transaction
                let signing_msg = tx.generate_signing_message().unwrap();
                let signature = sender.sign_message(&signing_msg).unwrap();

                batch_transactions.push((tx, signature));
            }

            let duration = start_time.elapsed();
            let throughput = batch_size as f64 / duration.as_secs_f64();

            println!("     Time: {:?} ({:.2} tx/sec)", duration, throughput);
            assert_eq!(batch_transactions.len(), batch_size);
        }

        println!("✅ Batch processing performance verified");
    }

    #[test]
    fn benchmark_memory_efficiency() {
        println!("📊 Benchmarking memory efficiency");

        let manager = AccountManager::new();
        let sender = manager.generate_single_key_account().unwrap();
        let recipient = manager.generate_single_key_account().unwrap();

        // Create transactions and measure serialization size
        let num_transactions = 1000;
        let mut total_size = 0usize;
        let mut min_size = usize::MAX;
        let mut max_size = 0usize;

        for i in 0..num_transactions {
            let tx = TransactionBuilder::with_defaults(ChainId::Testnet)
                .sender(sender.address())
                .sequence_number(i as u64)
                .max_gas_amount(200_000 + (i * 1000) as u64)
                .transfer(recipient.address(), 1_000_000 + i as u64)
                .unwrap()
                .build()
                .unwrap();

            let serialized = tx.to_vec();
            let size = serialized.len();

            total_size += size;
            min_size = min_size.min(size);
            max_size = max_size.max(size);
        }

        let avg_size = total_size / num_transactions as usize;
        let total_mb = total_size as f64 / 1_000_000.0;

        println!("✅ Memory efficiency metrics:");
        println!("   Transactions: {}", num_transactions);
        println!("   Min transaction size: {} bytes", min_size);
        println!("   Max transaction size: {} bytes", max_size);
        println!("   Average transaction size: {} bytes", avg_size);
        println!("   Total memory: {:.2} MB", total_mb);
        println!(
            "   Memory per transaction: {:.2} KB",
            avg_size as f64 / 1000.0
        );

        // Memory efficiency assertions
        assert!(avg_size < 1000, "Average transaction should be under 1KB");
        assert!(
            max_size < 2000,
            "No transaction should exceed 2KB for simple transfers"
        );
        assert!(
            min_size > 100,
            "Transactions should have reasonable minimum size"
        );
    }

    #[test]
    fn benchmark_argument_conversion_overhead() {
        println!("📊 Benchmarking argument conversion overhead");

        let iterations = 10_000;

        // Benchmark different argument types
        let test_cases = vec![
            (
                "u64",
                Box::new(|| 123456789u64.into_transaction_argument().unwrap())
                    as Box<dyn Fn() -> Vec<u8>>,
            ),
            (
                "bool",
                Box::new(|| true.into_transaction_argument().unwrap()),
            ),
            (
                "string",
                Box::new(|| "test string".into_transaction_argument().unwrap()),
            ),
            (
                "address",
                Box::new(|| AccountAddress::ZERO.into_transaction_argument().unwrap()),
            ),
            (
                "vector",
                Box::new(|| vec![1u8, 2, 3, 4, 5].into_transaction_argument().unwrap()),
            ),
        ];

        for (type_name, conversion_fn) in test_cases {
            let start_time = Instant::now();

            for _ in 0..iterations {
                let _bytes = conversion_fn();
            }

            let duration = start_time.elapsed();
            let avg_time = duration / iterations;

            println!(
                "   {} conversion: {:.2} μs average",
                type_name,
                avg_time.as_micros() as f64
            );

            // Conversion should be very fast
            assert!(
                avg_time.as_micros() < 100,
                "{} conversion should be under 100μs",
                type_name
            );
        }

        println!("✅ Argument conversion overhead is minimal");
    }

    #[test]
    fn benchmark_fluent_api_overhead() {
        println!("📊 Benchmarking fluent API method chaining overhead");

        let manager = AccountManager::new();
        let sender = manager.generate_single_key_account().unwrap();
        let recipient = manager.generate_single_key_account().unwrap();

        let iterations = 5_000;

        // Test builder with many chained methods
        let start_time = Instant::now();

        for i in 0..iterations {
            let _tx = TransactionBuilder::new()
                .sender(sender.address())
                .sequence_number(i as u64)
                .max_gas_amount(200_000)
                .gas_unit_price(100)
                .chain_id(ChainId::Testnet)
                .expiration_timestamp_secs(9999999999)
                .transfer(recipient.address(), 1_000_000)
                .unwrap()
                .build()
                .unwrap();
        }

        let chained_duration = start_time.elapsed();

        // Test equivalent builder with defaults (fewer method calls)
        let start_time = Instant::now();

        for i in 0..iterations {
            let _tx = TransactionBuilder::with_defaults(ChainId::Testnet)
                .sender(sender.address())
                .sequence_number(i as u64)
                .transfer(recipient.address(), 1_000_000)
                .unwrap()
                .build()
                .unwrap();
        }

        let defaults_duration = start_time.elapsed();

        let chained_avg = chained_duration / iterations as u32;
        let defaults_avg = defaults_duration / iterations as u32;
        let overhead = chained_avg.saturating_sub(defaults_avg);

        println!("✅ Fluent API overhead analysis:");
        println!("   Chained methods: {:?} average", chained_avg);
        println!("   With defaults: {:?} average", defaults_avg);
        println!("   Overhead per method chain: {:?}", overhead);

        // Overhead should be minimal
        assert!(
            overhead.as_micros() < 500,
            "Fluent API overhead should be under 500μs"
        );

        let overhead_percentage =
            (overhead.as_nanos() as f64 / defaults_avg.as_nanos() as f64) * 100.0;
        println!("   Overhead: {:.2}%", overhead_percentage);
        assert!(
            overhead_percentage < 50.0,
            "Fluent API overhead should be under 50%"
        );
    }

    #[test]
    fn benchmark_concurrent_transaction_building() {
        println!("📊 Benchmarking concurrent transaction building");

        use std::sync::{Arc, Mutex};
        use std::thread;

        let manager = Arc::new(AccountManager::new());
        let sender = Arc::new(manager.generate_single_key_account().unwrap());
        let results = Arc::new(Mutex::new(Vec::new()));

        let num_threads = 4;
        let transactions_per_thread = 500;
        let total_transactions = num_threads * transactions_per_thread;

        let start_time = Instant::now();
        let mut handles = Vec::new();

        for thread_id in 0..num_threads {
            let manager_clone = Arc::clone(&manager);
            let sender_clone = Arc::clone(&sender);
            let results_clone = Arc::clone(&results);

            let handle = thread::spawn(move || {
                let mut local_results = Vec::new();

                for i in 0..transactions_per_thread {
                    let recipient = manager_clone.generate_single_key_account().unwrap();
                    let sequence_number = (thread_id * transactions_per_thread + i) as u64;

                    let tx = TransactionBuilder::with_defaults(ChainId::Testnet)
                        .sender(sender_clone.address())
                        .sequence_number(sequence_number)
                        .transfer(recipient.address(), 1_000_000)
                        .unwrap()
                        .build()
                        .unwrap();

                    local_results.push(tx);
                }

                let mut results_guard = results_clone.lock().unwrap();
                results_guard.extend(local_results);
            });

            handles.push(handle);
        }

        // Wait for all threads
        for handle in handles {
            handle.join().unwrap();
        }

        let total_duration = start_time.elapsed();
        let final_results = results.lock().unwrap();
        let throughput = total_transactions as f64 / total_duration.as_secs_f64();

        println!("✅ Concurrent building performance:");
        println!("   Threads: {}", num_threads);
        println!("   Transactions per thread: {}", transactions_per_thread);
        println!("   Total transactions: {}", total_transactions);
        println!("   Total time: {:?}", total_duration);
        println!("   Concurrent throughput: {:.2} tx/sec", throughput);

        assert_eq!(final_results.len(), total_transactions);
        assert!(
            throughput > 500.0,
            "Concurrent throughput should be at least 500 tx/sec"
        );
    }
}
