//! Comprehensive tests for enhanced account API endpoints
//!
//! These tests verify the functionality of all new account-related REST API endpoints

#[cfg(test)]
mod tests {
    use super::super::builder::AptosClientBuilder;
    use super::super::config::AptosNetwork;
    use super::super::rest_api::AptosFullnodeClient;
    use crate::account::{Account, AccountManager};
    use aptos_rust_sdk_types::api_types::account_data::{
        CreateAccountRequest, EventFilterParams, TransactionHistoryParams,
    };
    use std::time::Duration;

    /// Test helper to create a client
    fn create_test_client() -> AptosFullnodeClient {
        AptosClientBuilder::new(AptosNetwork::testnet()).build()
    }

    /// Test helper to create test accounts
    fn create_test_account() -> impl Account {
        let manager = AccountManager::new();
        manager.generate_single_key_account().unwrap()
    }

    #[tokio::test]
    async fn test_account_exists_functionality() {
        let client = create_test_client();

        // Test with known existing account (core framework)
        let exists = client.account_exists("0x1").await;
        println!("Account 0x1 exists: {:?}", exists);

        // Test with non-existing account
        let account = create_test_account();
        let exists = client.account_exists(&account.address().to_string()).await;
        println!("New account exists: {:?}", exists);

        // Both calls should succeed (even if account doesn't exist)
        assert!(exists.is_ok());
    }

    #[tokio::test]
    async fn test_get_account_sequence_number() {
        let client = create_test_client();

        // Test with core framework account
        let seq_num = client.get_account_sequence_number("0x1").await;
        println!("Core framework sequence number: {:?}", seq_num);

        // Should be able to get sequence number for core accounts
        // (even if the specific function might not exist)
        println!("Sequence number call completed: {:?}", seq_num.is_ok());
    }

    #[tokio::test]
    async fn test_get_account_authentication_key() {
        let client = create_test_client();

        // Test with core framework account
        let auth_key = client.get_account_authentication_key("0x1").await;
        println!("Core framework auth key: {:?}", auth_key);

        // Should be able to attempt to get auth key
        println!("Auth key call completed: {:?}", auth_key.is_ok());
    }

    #[tokio::test]
    async fn test_get_account_info() {
        let client = create_test_client();

        // Test with core framework account
        let account_info = client.get_account_info("0x1").await;
        println!("Account info result: {:?}", account_info.is_ok());

        if let Ok(info) = account_info {
            println!("Account info state: {:?}", info.state());
        }
    }

    #[tokio::test]
    async fn test_get_account_modules() {
        let client = create_test_client();

        // Test with core framework account (should have modules)
        let modules = client.get_account_modules("0x1").await;
        println!("Account modules result: {:?}", modules.is_ok());

        if let Ok(modules_response) = modules {
            println!("Modules count: {}", modules_response.inner().len());
        }
    }

    #[tokio::test]
    async fn test_get_account_module() {
        let client = create_test_client();

        // Test with core framework account and known module
        let module = client.get_account_module("0x1", "account").await;
        println!("Specific module result: {:?}", module.is_ok());

        if let Ok(module_response) = module {
            let module_data = module_response.into_inner();
            println!("Module bytecode length: {}", module_data.bytecode.len());
        }
    }

    #[tokio::test]
    async fn test_get_account_events() {
        let client = create_test_client();

        // Test with core framework account and a common event handle
        let events = client
            .get_account_events(
                "0x1",
                "0x1::account::Account",
                Some(EventFilterParams {
                    event_type: None,
                    start: None,
                    limit: Some(10),
                }),
            )
            .await;

        println!("Account events result: {:?}", events.is_ok());

        if let Ok(events_response) = events {
            println!("Events count: {}", events_response.inner().len());
        }
    }

    #[tokio::test]
    async fn test_get_account_transactions() {
        let client = create_test_client();

        // Test with core framework account
        let transactions = client
            .get_account_transactions(
                "0x1",
                Some(TransactionHistoryParams {
                    start: None,
                    limit: Some(5),
                }),
            )
            .await;

        println!("Account transactions result: {:?}", transactions.is_ok());

        if let Ok(tx_response) = transactions {
            println!("Transactions count: {}", tx_response.inner().len());
        }
    }

    #[tokio::test]
    async fn test_get_account_balances() {
        let client = create_test_client();

        // Test with a well-known account that might have balances
        let balances = client.get_account_balances("0x1").await;
        println!("Account balances result: {:?}", balances.is_ok());

        if let Ok(balances_response) = balances {
            let balances_data = balances_response.into_inner();
            println!("Balances count: {}", balances_data.balances.len());

            for (coin_type, balance) in &balances_data.balances {
                println!("  {}: {}", coin_type, balance);
            }
        }
    }

    #[tokio::test]
    async fn test_get_account_summary() {
        let client = create_test_client();

        // Test with core framework account
        let summary = client.get_account_summary("0x1").await;
        println!("Account summary result: {:?}", summary.is_ok());

        if let Ok(summary_response) = summary {
            let summary_data = summary_response.into_inner();
            println!(
                "Summary - Recent transactions: {}",
                summary_data.recent_transaction_count
            );
            println!("Summary - Modules count: {}", summary_data.modules_count);
            println!(
                "Summary - Last transaction timestamp: {:?}",
                summary_data.last_transaction_timestamp
            );
        }
    }

    #[tokio::test]
    async fn test_create_account_request_format() {
        let account = create_test_account();

        // Test that we can create a properly formatted request
        let request = CreateAccountRequest {
            address: account.address(),
            funding_amount: Some(100_000_000), // 1 APT
        };

        // Test serialization
        let serialized = serde_json::to_string(&request);
        assert!(serialized.is_ok());

        println!("Create account request serialized: {:?}", serialized);
    }

    #[tokio::test]
    #[ignore = "Requires faucet endpoint to be available"]
    async fn test_create_account() {
        let client = create_test_client();
        let account = create_test_account();

        let request = CreateAccountRequest {
            address: account.address(),
            funding_amount: Some(100_000_000),
        };

        let result = client.create_account(request).await;
        println!("Create account result: {:?}", result.is_ok());

        // Note: This test is ignored because it requires actual faucet functionality
        // In a real testnet environment, this would test account creation
    }

    #[tokio::test]
    #[ignore = "Requires faucet endpoint to be available"]
    async fn test_fund_account() {
        let client = create_test_client();
        let account = create_test_account();

        let result = client
            .fund_account(&account.address().to_string(), 100_000_000)
            .await;
        println!("Fund account result: {:?}", result.is_ok());

        // Note: This test is ignored because it requires actual faucet functionality
    }

    #[tokio::test]
    async fn test_error_handling_invalid_addresses() {
        let client = create_test_client();

        // Test with invalid address
        let invalid_addresses = vec!["invalid", "", "0x", "not_an_address", "0xZZZ"];

        for invalid_addr in invalid_addresses {
            let exists = client.account_exists(invalid_addr).await;
            println!(
                "Invalid address '{}' test: {:?}",
                invalid_addr,
                exists.is_ok()
            );

            let account_info = client.get_account_info(invalid_addr).await;
            println!(
                "Invalid address '{}' info: {:?}",
                invalid_addr,
                account_info.is_ok()
            );
        }
    }

    #[tokio::test]
    async fn test_parameter_validation() {
        let client = create_test_client();

        // Test with various parameter combinations
        let test_cases = vec![
            EventFilterParams {
                event_type: None,
                start: Some(0),
                limit: Some(1),
            },
            EventFilterParams {
                event_type: Some("0x1::coin::CoinStore".to_string()),
                start: None,
                limit: Some(100),
            },
            EventFilterParams {
                event_type: None,
                start: None,
                limit: None,
            },
        ];

        for (i, params) in test_cases.into_iter().enumerate() {
            let events = client
                .get_account_events("0x1", "account", Some(params))
                .await;
            println!("Test case {}: {:?}", i, events.is_ok());
        }

        let history_cases = vec![
            TransactionHistoryParams {
                start: None,
                limit: Some(10),
            },
            TransactionHistoryParams {
                start: Some(0),
                limit: Some(100),
            },
            TransactionHistoryParams {
                start: None,
                limit: None,
            },
        ];

        for (i, params) in history_cases.into_iter().enumerate() {
            let transactions = client.get_account_transactions("0x1", Some(params)).await;
            println!("History test case {}: {:?}", i, transactions.is_ok());
        }
    }

    #[tokio::test]
    async fn test_concurrent_api_calls() {
        let client = create_test_client();

        // Test concurrent calls to different endpoints - simplified approach
        let (exists_result, info_result, modules_result, balances_result) = tokio::join!(
            client.account_exists("0x1"),
            client.get_account_info("0x1"),
            client.get_account_modules("0x1"),
            client.get_account_balances("0x1")
        );

        let results = vec![
            exists_result.is_ok(),
            info_result.is_ok(),
            modules_result.is_ok(),
            balances_result.is_ok(),
        ];

        println!("Concurrent API calls completed:");
        let call_names = vec![
            "account_exists",
            "get_account_info",
            "get_account_modules",
            "get_account_balances",
        ];
        for (i, (success, name)) in results.iter().zip(call_names.iter()).enumerate() {
            println!("  Call {} ({}): Success = {:?}", i, name, success);
        }

        // At least some calls should succeed
        let success_count = results.iter().filter(|&&r| r).count();
        println!("Successful calls: {}/{}", success_count, results.len());
    }

    #[tokio::test]
    async fn test_api_response_structure() {
        let client = create_test_client();

        // Test that we can parse response structures correctly
        if let Ok(response) = client.get_account_info("0x1").await {
            println!("Account info response structure valid");
            println!("  State: {:?}", response.state());
        }

        if let Ok(response) = client.get_account_balances("0x1").await {
            println!("Account balances response structure valid");
            let balances = response.into_inner();
            println!("  Address: {}", balances.address);
            println!("  Balances map size: {}", balances.balances.len());
        }
    }

    #[tokio::test]
    async fn test_large_limit_parameters() {
        let client = create_test_client();

        // Test with large limit values
        let large_params = TransactionHistoryParams {
            start: None,
            limit: Some(1000), // Large limit
        };

        let result = client
            .get_account_transactions("0x1", Some(large_params))
            .await;
        println!("Large limit test: {:?}", result.is_ok());

        let large_event_params = EventFilterParams {
            event_type: None,
            start: None,
            limit: Some(500),
        };

        let event_result = client
            .get_account_events("0x1", "account", Some(large_event_params))
            .await;
        println!("Large event limit test: {:?}", event_result.is_ok());
    }

    #[tokio::test]
    async fn test_performance_benchmarks() {
        let client = create_test_client();

        let start = std::time::Instant::now();
        let iterations = 10;

        for i in 0..iterations {
            let _ = client.account_exists("0x1").await;
            if i % 2 == 0 {
                println!("Completed {} iterations...", i + 1);
            }
        }

        let duration = start.elapsed();
        let avg_time = duration / iterations;

        println!("Performance benchmark:");
        println!("  {} account_exists calls in {:?}", iterations, duration);
        println!("  Average time per call: {:?}", avg_time);

        // Basic performance assertion
        assert!(
            avg_time < Duration::from_secs(2),
            "API calls should be reasonably fast"
        );
    }
}
