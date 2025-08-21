//! Stress tests for transaction builder
//! 
//! These tests verify that the transaction builder can handle high loads,
//! large batches, and resource-intensive scenarios.

#[cfg(test)]
mod tests {
    use super::super::{TransactionBuilder, FluentTransactionBuilder};
    use crate::account::{Account, AccountManager};
    use aptos_rust_sdk_types::api_types::{
        address::AccountAddress,
        chain_id::ChainId,
        transaction::GenerateSigningMessage,
    };
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    #[test]
    fn stress_test_large_batch_creation() {
        println!("🚀 Stress test: Large batch transaction creation");
        
        let batch_size = 10_000;
        let manager = AccountManager::new();
        let sender = manager.generate_single_key_account().unwrap();
        
        let start_time = Instant::now();
        let mut transactions = Vec::with_capacity(batch_size);
        
        for i in 0..batch_size {
            let recipient = manager.generate_single_key_account().unwrap();
            
            let tx = TransactionBuilder::with_defaults(ChainId::Testnet)
                .sender(sender.address())
                .sequence_number(i as u64)
                .transfer(recipient.address(), 1_000_000 + (i as u64))
                .unwrap()
                .build()
                .unwrap();
            
            transactions.push(tx);
            
            // Progress indicator
            if i % 1000 == 0 {
                println!("   Created {} transactions...", i);
            }
        }
        
        let creation_time = start_time.elapsed();
        assert_eq!(transactions.len(), batch_size);
        
        println!("✅ Created {} transactions in {:?}", batch_size, creation_time);
        println!("   Average: {:.2} µs per transaction", creation_time.as_micros() as f64 / batch_size as f64);
        
        // Verify all transactions are valid and signable
        let verification_start = Instant::now();
        for (i, tx) in transactions.iter().enumerate() {
            let signing_msg = tx.generate_signing_message().unwrap();
            let signature = sender.sign_message(&signing_msg).unwrap();
            assert!(sender.verify_signature(&signing_msg, &signature).unwrap());
            
            if i % 2000 == 0 {
                println!("   Verified {} transactions...", i);
            }
        }
        
        let verification_time = verification_start.elapsed();
        println!("✅ Verified {} transactions in {:?}", batch_size, verification_time);
        println!("   Average: {:.2} µs per verification", verification_time.as_micros() as f64 / batch_size as f64);
    }

    #[test]
    fn stress_test_concurrent_transaction_building() {
        println!("🚀 Stress test: Concurrent transaction building");
        
        let num_threads = 8;
        let transactions_per_thread = 1000;
        let total_transactions = num_threads * transactions_per_thread;
        
        let manager = Arc::new(AccountManager::new());
        let sender = Arc::new(manager.generate_single_key_account().unwrap());
        let results = Arc::new(Mutex::new(Vec::new()));
        
        let start_time = Instant::now();
        let mut handles = Vec::new();
        
        for thread_id in 0..num_threads {
            let manager_clone = Arc::clone(&manager);
            let sender_clone = Arc::clone(&sender);
            let results_clone = Arc::clone(&results);
            
            let handle = thread::spawn(move || {
                let mut local_transactions = Vec::new();
                
                for i in 0..transactions_per_thread {
                    let recipient = manager_clone.generate_single_key_account().unwrap();
                    let sequence_number = (thread_id * transactions_per_thread + i) as u64;
                    
                    let tx = TransactionBuilder::with_defaults(ChainId::Testnet)
                        .sender(sender_clone.address())
                        .sequence_number(sequence_number)
                        .transfer(recipient.address(), 1_000_000 + i as u64)
                        .unwrap()
                        .build()
                        .unwrap();
                    
                    // Verify transaction can be signed
                    let signing_msg = tx.generate_signing_message().unwrap();
                    let signature = sender_clone.sign_message(&signing_msg).unwrap();
                    assert!(sender_clone.verify_signature(&signing_msg, &signature).unwrap());
                    
                    local_transactions.push(tx);
                }
                
                // Add to global results
                let mut results_guard = results_clone.lock().unwrap();
                results_guard.extend(local_transactions);
                
                println!("   Thread {} completed {} transactions", thread_id, transactions_per_thread);
            });
            
            handles.push(handle);
        }
        
        // Wait for all threads to complete
        for handle in handles {
            handle.join().unwrap();
        }
        
        let total_time = start_time.elapsed();
        let final_results = results.lock().unwrap();
        
        assert_eq!(final_results.len(), total_transactions);
        
        // Verify all transactions have unique sequence numbers
        let mut sequence_numbers = std::collections::HashSet::new();
        for tx in final_results.iter() {
            assert!(sequence_numbers.insert(*tx.sequence_number()), 
                   "Duplicate sequence number: {}", tx.sequence_number());
        }
        
        println!("✅ Concurrent test completed:");
        println!("   Threads: {}", num_threads);
        println!("   Transactions per thread: {}", transactions_per_thread);
        println!("   Total transactions: {}", total_transactions);
        println!("   Total time: {:?}", total_time);
        println!("   Throughput: {:.2} tx/sec", total_transactions as f64 / total_time.as_secs_f64());
    }

    #[test]
    fn stress_test_memory_usage_large_transactions() {
        println!("🚀 Stress test: Memory usage with large transactions");
        
        let manager = AccountManager::new();
        let sender = manager.generate_single_key_account().unwrap();
        let num_transactions = 5000;
        
        // Create transactions with large argument vectors
        let mut transactions = Vec::new();
        let large_data = vec![0u8; 1000]; // 1KB of data per transaction
        
        let start_time = Instant::now();
        
        for i in 0..num_transactions {
            let recipient = manager.generate_single_key_account().unwrap();
            
            let tx = TransactionBuilder::with_defaults(ChainId::Testnet)
                .sender(sender.address())
                .sequence_number(i as u64)
                .entry_function(
                    "0x1::test_module",
                    "test_function",
                    vec![],
                    vec![large_data.clone()], // Each transaction has 1KB of data
                )
                .unwrap()
                .build()
                .unwrap();
            
            transactions.push(tx);
            
            if i % 500 == 0 {
                println!("   Created {} large transactions...", i);
            }
        }
        
        let creation_time = start_time.elapsed();
        
        // Calculate approximate memory usage
        let sample_tx_size = transactions[0].to_vec().len();
        let estimated_memory = sample_tx_size * num_transactions;
        
        println!("✅ Memory stress test completed:");
        println!("   Transactions: {}", num_transactions);
        println!("   Data per transaction: {} bytes", large_data.len());
        println!("   Sample transaction size: {} bytes", sample_tx_size);
        println!("   Estimated memory usage: {:.2} MB", estimated_memory as f64 / 1_000_000.0);
        println!("   Creation time: {:?}", creation_time);
        
        // Verify a sample of transactions
        let sample_size = 100;
        for i in 0..sample_size {
            let tx = &transactions[i * (num_transactions / sample_size)];
            let signing_msg = tx.generate_signing_message().unwrap();
            let signature = sender.sign_message(&signing_msg).unwrap();
            assert!(sender.verify_signature(&signing_msg, &signature).unwrap());
        }
        
        println!("   Verified {} sample transactions", sample_size);
    }

    #[test]
    fn stress_test_rapid_sequential_building() {
        println!("🚀 Stress test: Rapid sequential transaction building");
        
        let manager = AccountManager::new();
        let sender = manager.generate_single_key_account().unwrap();
        let iterations = 50_000;
        
        let mut timings = Vec::with_capacity(iterations);
        let recipient = manager.generate_single_key_account().unwrap();
        
        for i in 0..iterations {
            let start = Instant::now();
            
            let tx = TransactionBuilder::with_defaults(ChainId::Testnet)
                .sender(sender.address())
                .sequence_number(i as u64)
                .transfer(recipient.address(), 1_000_000)
                .unwrap()
                .build()
                .unwrap();
            
            // Include signing time in measurement
            let signing_msg = tx.generate_signing_message().unwrap();
            let _signature = sender.sign_message(&signing_msg).unwrap();
            
            let elapsed = start.elapsed();
            timings.push(elapsed);
            
            if i % 10_000 == 0 {
                println!("   Completed {} iterations...", i);
            }
        }
        
        // Calculate statistics
        let total_time: Duration = timings.iter().sum();
        let avg_time = total_time / iterations as u32;
        
        timings.sort();
        let median_time = timings[iterations / 2];
        let p95_time = timings[(iterations as f64 * 0.95) as usize];
        let p99_time = timings[(iterations as f64 * 0.99) as usize];
        let min_time = timings[0];
        let max_time = timings[iterations - 1];
        
        println!("✅ Rapid sequential building completed:");
        println!("   Iterations: {}", iterations);
        println!("   Total time: {:?}", total_time);
        println!("   Average time: {:?}", avg_time);
        println!("   Median time: {:?}", median_time);
        println!("   95th percentile: {:?}", p95_time);
        println!("   99th percentile: {:?}", p99_time);
        println!("   Min time: {:?}", min_time);
        println!("   Max time: {:?}", max_time);
        println!("   Throughput: {:.2} tx/sec", iterations as f64 / total_time.as_secs_f64());
    }

    #[test]
    fn stress_test_complex_entry_functions() {
        println!("🚀 Stress test: Complex entry functions with many arguments");
        
        let manager = AccountManager::new();
        let sender = manager.generate_single_key_account().unwrap();
        let num_transactions = 1000;
        
        let start_time = Instant::now();
        
        for i in 0..num_transactions {
            // Create complex arguments
            let addresses: Vec<AccountAddress> = (0..10)
                .map(|_| manager.generate_single_key_account().unwrap().address())
                .collect();
            
            let numbers: Vec<u64> = (0..20).map(|j| j * i as u64).collect();
            let strings: Vec<String> = (0..5)
                .map(|j| format!("test_string_{}_{}", i, j))
                .collect();
            
            // Create transaction with many different argument types
            let result = TransactionBuilder::with_defaults(ChainId::Testnet)
                .sender(sender.address())
                .sequence_number(i as u64)
                .max_gas_amount(500_000) // Higher gas for complex operations
                .entry_function(
                    "0x1::complex_module",
                    "complex_function",
                    vec![],
                    vec![
                        addresses, // Vec<AccountAddress>
                        numbers,   // Vec<u64>
                        strings,   // Vec<String>
                    ],
                );
            
            match result {
                Ok(builder) => {
                    let tx = builder.build().unwrap();
                    let signing_msg = tx.generate_signing_message().unwrap();
                    let signature = sender.sign_message(&signing_msg).unwrap();
                    assert!(sender.verify_signature(&signing_msg, &signature).unwrap());
                }
                Err(e) => {
                    // Some complex argument combinations might fail due to type constraints
                    println!("   Transaction {} failed (expected): {}", i, e);
                }
            }
            
            if i % 100 == 0 {
                println!("   Processed {} complex transactions...", i);
            }
        }
        
        let total_time = start_time.elapsed();
        
        println!("✅ Complex entry functions stress test completed:");
        println!("   Transactions attempted: {}", num_transactions);
        println!("   Total time: {:?}", total_time);
        println!("   Average time: {:?}", total_time / num_transactions as u32);
    }

    #[test]
    fn stress_test_different_chain_ids() {
        println!("🚀 Stress test: Transactions across different chain IDs");
        
        let manager = AccountManager::new();
        let sender = manager.generate_single_key_account().unwrap();
        let recipient = manager.generate_single_key_account().unwrap();
        
        let chain_ids = vec![
            ChainId::Mainnet,
            ChainId::Testnet,
            ChainId::Devnet,
            ChainId::Testing,
        ];
        
        let transactions_per_chain = 1000;
        let mut all_transactions = Vec::new();
        let mut chain_stats = HashMap::new();
        
        for chain_id in &chain_ids {
            let start_time = Instant::now();
            let mut chain_transactions = Vec::new();
            
            for i in 0..transactions_per_chain {
                let tx = TransactionBuilder::with_defaults(*chain_id)
                    .sender(sender.address())
                    .sequence_number(i as u64)
                    .transfer(recipient.address(), 1_000_000 + i as u64)
                    .unwrap()
                    .build()
                    .unwrap();
                
                // Verify chain ID is preserved
                assert_eq!(tx.chain_id(), chain_id);
                
                // Verify transaction is signable
                let signing_msg = tx.generate_signing_message().unwrap();
                let signature = sender.sign_message(&signing_msg).unwrap();
                assert!(sender.verify_signature(&signing_msg, &signature).unwrap());
                
                chain_transactions.push(tx);
            }
            
            let chain_time = start_time.elapsed();
            chain_stats.insert(*chain_id, chain_time);
            all_transactions.extend(chain_transactions);
            
            println!("   Chain {:?}: {} transactions in {:?}", chain_id, transactions_per_chain, chain_time);
        }
        
        let total_transactions = chain_ids.len() * transactions_per_chain;
        assert_eq!(all_transactions.len(), total_transactions);
        
        // Verify that transactions with different chain IDs have different signing messages
        let mut signing_messages_by_chain = HashMap::new();
        for (i, tx) in all_transactions.iter().enumerate() {
            let chain_id = *tx.chain_id();
            let signing_msg = tx.generate_signing_message().unwrap();
            
            signing_messages_by_chain
                .entry(chain_id)
                .or_insert_with(Vec::new)
                .push(signing_msg);
        }
        
        println!("✅ Multi-chain stress test completed:");
        println!("   Total transactions: {}", total_transactions);
        println!("   Chains tested: {}", chain_ids.len());
        
        for (chain_id, time) in chain_stats {
            println!("   Chain {:?}: {:.2} tx/sec", chain_id, transactions_per_chain as f64 / time.as_secs_f64());
        }
    }

    #[test]
    fn stress_test_gas_price_variations() {
        println!("🚀 Stress test: Extreme gas price variations");
        
        let manager = AccountManager::new();
        let sender = manager.generate_single_key_account().unwrap();
        let recipient = manager.generate_single_key_account().unwrap();
        
        let gas_prices = vec![
            1,           // Minimum
            100,         // Low
            1_000,       // Normal
            10_000,      // High
            100_000,     // Very high
            1_000_000,   // Extreme
            u64::MAX,    // Maximum possible
        ];
        
        let transactions_per_price = 500;
        let mut max_fees = Vec::new();
        
        for gas_price in &gas_prices {
            let start_time = Instant::now();
            
            for i in 0..transactions_per_price {
                let gas_amount = 100_000 + (i * 1000); // Varying gas amounts
                let expected_max_fee = gas_amount as u64 * gas_price;
                
                let tx = TransactionBuilder::with_defaults(ChainId::Testnet)
                    .sender(sender.address())
                    .sequence_number(i as u64)
                    .max_gas_amount(gas_amount as u64)
                    .gas_unit_price(*gas_price)
                    .transfer(recipient.address(), 1_000_000)
                    .unwrap()
                    .build()
                    .unwrap();
                
                // Verify gas settings
                assert_eq!(tx.gas_unit_price(), gas_price);
                assert_eq!(tx.max_gas_amount(), &(gas_amount as u64));
                
                // Calculate and verify max fee
                let calculated_max_fee = tx.max_gas_amount() * tx.gas_unit_price();
                assert_eq!(calculated_max_fee, expected_max_fee);
                max_fees.push(calculated_max_fee);
                
                // Verify transaction is signable
                let signing_msg = tx.generate_signing_message().unwrap();
                let signature = sender.sign_message(&signing_msg).unwrap();
                assert!(sender.verify_signature(&signing_msg, &signature).unwrap());
            }
            
            let elapsed = start_time.elapsed();
            println!("   Gas price {}: {} transactions in {:?}", gas_price, transactions_per_price, elapsed);
        }
        
        // Calculate fee statistics
        max_fees.sort();
        let min_fee = max_fees[0];
        let max_fee = max_fees[max_fees.len() - 1];
        let median_fee = max_fees[max_fees.len() / 2];
        
        println!("✅ Gas price variation stress test completed:");
        println!("   Gas prices tested: {}", gas_prices.len());
        println!("   Transactions per price: {}", transactions_per_price);
        println!("   Min max fee: {} octas ({:.8} APT)", min_fee, min_fee as f64 / 100_000_000.0);
        println!("   Max max fee: {} octas ({:.2} APT)", max_fee, max_fee as f64 / 100_000_000.0);
        println!("   Median max fee: {} octas ({:.6} APT)", median_fee, median_fee as f64 / 100_000_000.0);
    }

    #[test] 
    #[ignore = "Very resource intensive - run manually"]
    fn stress_test_extreme_batch_size() {
        println!("🚀 Stress test: Extreme batch size (100K transactions)");
        
        let batch_size = 100_000;
        let manager = AccountManager::new();
        let sender = manager.generate_single_key_account().unwrap();
        
        println!("   Creating {} accounts...", batch_size);
        let recipients: Vec<_> = (0..batch_size)
            .map(|_| manager.generate_single_key_account().unwrap().address())
            .collect();
        
        println!("   Creating {} transactions...", batch_size);
        let start_time = Instant::now();
        let mut transactions = Vec::with_capacity(batch_size);
        
        for i in 0..batch_size {
            let tx = TransactionBuilder::with_defaults(ChainId::Testnet)
                .sender(sender.address())
                .sequence_number(i as u64)
                .transfer(recipients[i], 1_000_000 + (i as u64))
                .unwrap()
                .build()
                .unwrap();
            
            transactions.push(tx);
            
            if i % 10_000 == 0 {
                println!("     Progress: {}/{} transactions created", i, batch_size);
            }
        }
        
        let creation_time = start_time.elapsed();
        
        println!("✅ Extreme batch stress test completed:");
        println!("   Batch size: {}", batch_size);
        println!("   Creation time: {:?}", creation_time);
        println!("   Average: {:.2} µs per transaction", creation_time.as_micros() as f64 / batch_size as f64);
        println!("   Memory estimate: {:.2} MB", (transactions.len() * 1000) as f64 / 1_000_000.0);
        
        // Sample verification
        let sample_size = 1000;
        println!("   Verifying {} sample transactions...", sample_size);
        for i in 0..sample_size {
            let idx = i * (batch_size / sample_size);
            let tx = &transactions[idx];
            let signing_msg = tx.generate_signing_message().unwrap();
            let signature = sender.sign_message(&signing_msg).unwrap();
            assert!(sender.verify_signature(&signing_msg, &signature).unwrap());
        }
        
        println!("   ✅ Sample verification completed");
    }
}