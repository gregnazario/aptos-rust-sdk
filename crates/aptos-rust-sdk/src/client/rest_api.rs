use crate::client::builder::AptosClientBuilder;
use crate::client::config::AptosNetwork;
use crate::client::response::{FullnodeResponse, ParsableResponse};
use aptos_rust_sdk_types::api_types::account::AccountResource;
use aptos_rust_sdk_types::api_types::account_data::{
    AccountInfo, AccountModule, AccountEvent, AccountTransaction, 
    AccountBalances, AccountSummary, CreateAccountRequest, CreateAccountResponse,
    EventFilterParams, TransactionHistoryParams
};
use aptos_rust_sdk_types::api_types::batch::{
    BatchTransactionRequest, BatchTransactionResponse, BatchStatusRequest, 
    BatchStatusResponse, BatchConfig
};
use aptos_rust_sdk_types::api_types::transaction::SignedTransaction;
use aptos_rust_sdk_types::api_types::view::ViewRequest;
use aptos_rust_sdk_types::mime_types::{
    ACCEPT_BCS, BCS_SIGNED_TRANSACTION, BCS_VIEW_FUNCTION, JSON,
};
use aptos_rust_sdk_types::state::State;
use aptos_rust_sdk_types::AptosResult;
use reqwest::header::{ACCEPT, CONTENT_TYPE};
use reqwest::Client as ReqwestClient;
use serde::de::DeserializeOwned;
use url::Url;

/// The Aptos client used for interacting with the blockchain
#[derive(Debug, Clone)]
pub struct AptosFullnodeClient {
    /// The network associated with this client
    pub(crate) network: AptosNetwork,
    /// Underlying HTTP REST client
    pub(crate) rest_client: ReqwestClient,
}

impl AptosFullnodeClient {
    /// Create a builder for the `AptosClient`
    pub fn builder(network: AptosNetwork) -> AptosClientBuilder {
        AptosClientBuilder::new(network)
    }

    /// Retrieve the network information for the client
    pub fn network(&self) -> &AptosNetwork {
        &self.network
    }

    /// Retrieves the transaction by hash.  Note that pending transactions can only be retrieved by
    /// hash
    pub async fn get_transaction_by_hash(
        &self,
        hash: String,
    ) -> AptosResult<FullnodeResponse<String>> {
        let url = self.build_rest_path(&format!("v1/transactions/by_hash/{}", hash))?;
        self.rest_get(url).await
    }

    /// Retrieves the transaction by ledger version.  Note that transactions are always committed
    /// with a ledger version
    pub async fn get_transaction_by_version(
        &self,
        version: u64,
    ) -> AptosResult<FullnodeResponse<String>> {
        let url = self.build_rest_path(&format!("v1/transactions/by_version/{}", version))?;
        self.rest_get(url).await
    }

    /// Retrieve the blockchain state
    pub async fn get_state(&self) -> AptosResult<State> {
        let url = self.build_rest_path("v1")?;
        let response = self
            .rest_client
            .get(url)
            .header(ACCEPT, ACCEPT_BCS)
            .send()
            .await?;

        let parsable_response = ParsableResponse(response);
        Ok(parsable_response.state()?)
    }

    /// Estimate the gas price for a transaction
    pub async fn get_estimate_gas_price(&self) -> AptosResult<FullnodeResponse<serde_json::Value>> {
        let url = self.build_rest_path("v1/estimate_gas_price")?;
        self.rest_get(url).await
    }

    /// Account Resources
    pub async fn get_account_resources(
        &self,
        address: String,
    ) -> AptosResult<FullnodeResponse<Vec<AccountResource>>> {
        let url = self.build_rest_path(&format!("v1/accounts/{}/resources", address))?;
        self.rest_get(url).await
    }

    pub async fn get_account_balance(
        &self,
        address: String,
        asset_type: String,
    ) -> AptosResult<FullnodeResponse<serde_json::Value>> {
        let url =
            self.build_rest_path(&format!("v1/accounts/{}/balance/{}", address, asset_type))?;
        self.rest_get(url).await
    }

    /// submit a transaction to the network.  This is a blocking call and will wait for the
    pub async fn submit_transaction(
        &self,
        signed_transaction: SignedTransaction,
    ) -> AptosResult<FullnodeResponse<serde_json::Value>> {
        let url = self.build_rest_path("v1/transactions")?;
        let response = self
            .rest_client
            .post(url)
            .header(CONTENT_TYPE, BCS_SIGNED_TRANSACTION)
            .header(ACCEPT, JSON)
            .body(signed_transaction.to_vec())
            .send()
            .await?;

        let parsable_response = ParsableResponse(response);
        parsable_response.parse_response().await
    }

    /// simulate a transaction to the network.  This is a blocking call and will wait for the
    pub async fn simulate_transaction(
        &self,
        signed_transaction: SignedTransaction,
    ) -> AptosResult<FullnodeResponse<serde_json::Value>> {
        let url = self.build_rest_path("v1/transactions/simulate")?;
        let response = self
            .rest_client
            .post(url)
            .header(CONTENT_TYPE, BCS_SIGNED_TRANSACTION)
            .header(ACCEPT, JSON)
            .body(signed_transaction.to_vec())
            .send()
            .await?;

        let parsable_response = ParsableResponse(response);
        parsable_response.parse_response().await
    }

    pub async fn view_function(
        &self,
        view_request: ViewRequest,
    ) -> AptosResult<FullnodeResponse<serde_json::Value>> {
        let url = self.build_rest_path("v1/view")?;
        let response = self
            .rest_client
            .post(url)
            .header(CONTENT_TYPE, JSON)
            .header(ACCEPT, JSON)
            .body(serde_json::to_string(&view_request)?)
            .send()
            .await?;

        let parsable_response = ParsableResponse(response);
        parsable_response.parse_response().await
    }

    // ===========================
    // Enhanced Account Operations
    // ===========================

    /// Get comprehensive account information
    pub async fn get_account_info(
        &self,
        address: &str,
    ) -> AptosResult<FullnodeResponse<AccountInfo>> {
        let url = self.build_rest_path(&format!("v1/accounts/{}", address))?;
        self.rest_get(url).await
    }

    /// Get account modules (Move bytecode)
    pub async fn get_account_modules(
        &self,
        address: &str,
    ) -> AptosResult<FullnodeResponse<Vec<AccountModule>>> {
        let url = self.build_rest_path(&format!("v1/accounts/{}/modules", address))?;
        self.rest_get(url).await
    }

    /// Get a specific account module by name
    pub async fn get_account_module(
        &self,
        address: &str,
        module_name: &str,
    ) -> AptosResult<FullnodeResponse<AccountModule>> {
        let url = self.build_rest_path(&format!("v1/accounts/{}/module/{}", address, module_name))?;
        self.rest_get(url).await
    }

    /// Get account events with filtering
    pub async fn get_account_events(
        &self,
        address: &str,
        event_handle: &str,
        params: Option<EventFilterParams>,
    ) -> AptosResult<FullnodeResponse<Vec<AccountEvent>>> {
        let mut url = self.build_rest_path(&format!("v1/accounts/{}/events/{}", address, event_handle))?;
        
        if let Some(filter_params) = params {
            let mut query_pairs = url.query_pairs_mut();
            
            if let Some(start) = filter_params.start {
                query_pairs.append_pair("start", &start.to_string());
            }
            if let Some(limit) = filter_params.limit {
                query_pairs.append_pair("limit", &limit.to_string());
            }
        }
        
        self.rest_get(url).await
    }

    /// Get account transaction history
    pub async fn get_account_transactions(
        &self,
        address: &str,
        params: Option<TransactionHistoryParams>,
    ) -> AptosResult<FullnodeResponse<Vec<AccountTransaction>>> {
        let mut url = self.build_rest_path(&format!("v1/accounts/{}/transactions", address))?;
        
        if let Some(history_params) = params {
            let mut query_pairs = url.query_pairs_mut();
            
            if let Some(start) = history_params.start {
                query_pairs.append_pair("start", &start.to_string());
            }
            if let Some(limit) = history_params.limit {
                query_pairs.append_pair("limit", &limit.to_string());
            }
        }
        
        self.rest_get(url).await
    }

    /// Get all account balances for supported coin types
    pub async fn get_account_balances(
        &self,
        address: &str,
    ) -> AptosResult<FullnodeResponse<AccountBalances>> {
        // This would typically query multiple coin types
        // For now, we'll implement it as a view function call to get primary balance
        // In a full implementation, this would iterate over known coin types
        
        let url = self.build_rest_path(&format!("v1/accounts/{}/resources", address))?;
        let resources: FullnodeResponse<Vec<AccountResource>> = self.rest_get(url).await?;
        
        // Process resources to extract balance information
        let mut balances = std::collections::HashMap::new();
        
        for resource in resources.inner() {
            if resource.type_.contains("0x1::coin::CoinStore") {
                // Extract coin type and balance from resource data
                if let Some(coin_data) = resource.data.as_object() {
                    if let Some(coin_value) = coin_data.get("coin") {
                        if let Some(balance_str) = coin_value.get("value") {
                            if let Some(balance) = balance_str.as_str() {
                                balances.insert(resource.type_.clone(), balance.to_string());
                            }
                        }
                    }
                }
            }
        }
        
        let account_balances = AccountBalances {
            address: address.parse().map_err(|_| anyhow::anyhow!("Invalid address"))?,
            balances,
        };
        
        Ok(FullnodeResponse::new(account_balances, resources.state().clone()))
    }

    /// Get comprehensive account summary
    pub async fn get_account_summary(
        &self,
        address: &str,
    ) -> AptosResult<FullnodeResponse<AccountSummary>> {
        // Fetch account info
        let account_info = self.get_account_info(address).await?;
        let state = account_info.state().clone();
        let info = account_info.into_inner();
        
        // Fetch account balances
        let account_balances = self.get_account_balances(address).await?;
        let balances = account_balances.into_inner();
        
        // Fetch recent transactions count (last 10)
        let recent_transactions = self.get_account_transactions(
            address, 
            Some(TransactionHistoryParams { start: None, limit: Some(10) })
        ).await?;
        
        // Fetch modules count
        let modules = self.get_account_modules(address).await?;
        
        let summary = AccountSummary {
            info,
            balances, 
            recent_transaction_count: recent_transactions.inner().len() as u64,
            modules_count: modules.inner().len() as u64,
            last_transaction_timestamp: recent_transactions.inner()
                .first()
                .and_then(|tx| tx.timestamp),
        };
        
        Ok(FullnodeResponse::new(summary, state))
    }

    /// Create account (for devnet/testnet - typically via faucet)
    pub async fn create_account(
        &self,
        request: CreateAccountRequest,
    ) -> AptosResult<FullnodeResponse<CreateAccountResponse>> {
        let url = self.build_rest_path("v1/accounts")?;
        let response = self
            .rest_client
            .post(url)
            .header(CONTENT_TYPE, JSON)
            .header(ACCEPT, JSON)
            .body(serde_json::to_string(&request)?)
            .send()
            .await?;

        let parsable_response = ParsableResponse(response);
        parsable_response.parse_response().await
    }

    /// Fund account (for devnet/testnet - via faucet)
    pub async fn fund_account(
        &self,
        address: &str,
        amount: u64,
    ) -> AptosResult<FullnodeResponse<serde_json::Value>> {
        let url = self.build_rest_path(&format!("v1/mint/{}/{}", address, amount))?;
        let response = self
            .rest_client
            .post(url)
            .header(ACCEPT, JSON)
            .send()
            .await?;

        let parsable_response = ParsableResponse(response);
        parsable_response.parse_response().await
    }

    /// Check if account exists
    pub async fn account_exists(&self, address: &str) -> AptosResult<bool> {
        let view_request = ViewRequest {
            function: "0x1::account::exists_at".to_string(),
            type_arguments: vec![],
            arguments: vec![serde_json::Value::String(address.to_string())],
        };

        match self.view_function(view_request).await {
            Ok(response) => {
                let result = response.into_inner();
                if let Some(array) = result.as_array() {
                    if let Some(exists_value) = array.first() {
                        if let Some(exists) = exists_value.as_bool() {
                            return Ok(exists);
                        }
                    }
                }
                Ok(false)
            }
            Err(_) => Ok(false),
        }
    }

    /// Get account sequence number
    pub async fn get_account_sequence_number(&self, address: &str) -> AptosResult<u64> {
        let view_request = ViewRequest {
            function: "0x1::account::get_sequence_number".to_string(),
            type_arguments: vec![],
            arguments: vec![serde_json::Value::String(address.to_string())],
        };

        let response = self.view_function(view_request).await?;
        let result = response.into_inner();
        
        if let Some(array) = result.as_array() {
            if let Some(seq_value) = array.first() {
                if let Some(seq_str) = seq_value.as_str() {
                    return seq_str.parse().map_err(|e| anyhow::anyhow!("Failed to parse sequence number: {}", e).into());
                }
            }
        }
        
        Err(anyhow::anyhow!("Failed to get sequence number").into())
    }

    /// Get account authentication key
    pub async fn get_account_authentication_key(&self, address: &str) -> AptosResult<String> {
        let view_request = ViewRequest {
            function: "0x1::account::get_authentication_key".to_string(),
            type_arguments: vec![],
            arguments: vec![serde_json::Value::String(address.to_string())],
        };

        let response = self.view_function(view_request).await?;
        let result = response.into_inner();
        
        if let Some(array) = result.as_array() {
            if let Some(auth_key_value) = array.first() {
                if let Some(auth_key_str) = auth_key_value.as_str() {
                    return Ok(auth_key_str.to_string());
                }
            }
        }
        
        Err(anyhow::anyhow!("Failed to get authentication key").into())
    }

    // ===========================
    // Batch Transaction Operations  
    // ===========================

    /// Submit multiple transactions as a batch
    pub async fn submit_batch_transactions(
        &self,
        batch_request: BatchTransactionRequest,
    ) -> AptosResult<FullnodeResponse<BatchTransactionResponse>> {
        let url = self.build_rest_path("v1/transactions/batch")?;
        let response = self
            .rest_client
            .post(url)
            .header(CONTENT_TYPE, JSON)
            .header(ACCEPT, JSON)
            .body(serde_json::to_string(&batch_request)?)
            .send()
            .await?;

        let parsable_response = ParsableResponse(response);
        parsable_response.parse_response().await
    }

    /// Submit multiple transactions concurrently (simpler API)
    pub async fn submit_transactions_concurrent(
        &self,
        transactions: Vec<SignedTransaction>,
    ) -> AptosResult<Vec<AptosResult<FullnodeResponse<serde_json::Value>>>> {
        // Execute all transactions concurrently using join_all
        let futures = transactions.into_iter().map(|tx| {
            let client = self.clone();
            async move { client.submit_transaction(tx).await }
        });
        
        // Use tokio's join_all for proper concurrent execution
        let results: Vec<_> = futures::future::join_all(futures).await;
        
        Ok(results)
    }

    /// Get batch transaction status
    pub async fn get_batch_status(
        &self,
        batch_id: &str,
        include_details: bool,
    ) -> AptosResult<FullnodeResponse<BatchStatusResponse>> {
        let request = BatchStatusRequest {
            batch_id: batch_id.to_string(),
            include_transaction_details: include_details,
        };
        
        let url = self.build_rest_path(&format!("v1/transactions/batch/{}/status", batch_id))?;
        let response = self
            .rest_client
            .post(url)
            .header(CONTENT_TYPE, JSON)
            .header(ACCEPT, JSON)
            .body(serde_json::to_string(&request)?)
            .send()
            .await?;

        let parsable_response = ParsableResponse(response);
        parsable_response.parse_response().await
    }

    /// Cancel a batch transaction (if supported by the network)
    pub async fn cancel_batch(
        &self,
        batch_id: &str,
    ) -> AptosResult<FullnodeResponse<serde_json::Value>> {
        let url = self.build_rest_path(&format!("v1/transactions/batch/{}/cancel", batch_id))?;
        let response = self
            .rest_client
            .post(url)
            .header(ACCEPT, JSON)
            .send()
            .await?;

        let parsable_response = ParsableResponse(response);
        parsable_response.parse_response().await
    }

    /// Get batch processing configuration from the network
    pub async fn get_batch_config(&self) -> AptosResult<FullnodeResponse<BatchConfig>> {
        let url = self.build_rest_path("v1/transactions/batch/config")?;
        self.rest_get(url).await
    }

    /// Estimate batch processing cost and time
    pub async fn estimate_batch_cost(
        &self,
        transactions: &[SignedTransaction],
    ) -> AptosResult<FullnodeResponse<serde_json::Value>> {
        let url = self.build_rest_path("v1/transactions/batch/estimate")?;
        let response = self
            .rest_client
            .post(url)
            .header(CONTENT_TYPE, JSON)
            .header(ACCEPT, JSON)
            .body(serde_json::to_string(&transactions)?)
            .send()
            .await?;

        let parsable_response = ParsableResponse(response);
        parsable_response.parse_response().await
    }

    /// Monitor batch progress with polling
    pub async fn monitor_batch_progress(
        &self,
        batch_id: &str,
        poll_interval_ms: u64,
        max_polls: usize,
    ) -> AptosResult<BatchStatusResponse> {
        for _poll_count in 0..max_polls {
            let status_response = self.get_batch_status(batch_id, true).await?;
            let status = status_response.into_inner();
            
            if status.is_complete() {
                return Ok(status);
            }
            
            // Wait before next poll
            tokio::time::sleep(tokio::time::Duration::from_millis(poll_interval_ms)).await;
        }
        
        Err(anyhow::anyhow!("Batch monitoring timed out after {} polls", max_polls).into())
    }

    /// Private function that handles BCS underneath
    async fn rest_get<T: DeserializeOwned>(&self, url: Url) -> AptosResult<FullnodeResponse<T>> {
        let response = self
            .rest_client
            .get(url)
            .header(ACCEPT, JSON)
            .send()
            .await?;

        println!("{:?}", response);

        let parsable_response = ParsableResponse(response);
        parsable_response.parse_response().await
    }

    /// Helper function to build the REST path on the current URL
    fn build_rest_path(&self, path: &str) -> AptosResult<Url> {
        let out = self.network.rest_url().join(path)?;
        Ok(out)
    }
}

#[cfg(test)]
mod view_function_tests {
    use super::*;
    use aptos_rust_sdk_types::api_types::move_types::{MoveStructTag, MoveType};
    use serde_json::Value;

    #[tokio::test]
    async fn test_view_function_with_struct_type_argument() {
        let builder = AptosClientBuilder::new(AptosNetwork::testnet());
        let client = builder.build();

        // Test view function with struct type argument (this is supported)
        let view_request = ViewRequest {
            function: "0x1::coin::balance".to_string(),
            type_arguments: vec![MoveType::Struct(MoveStructTag {
                address: "0x1".to_string(),
                module: "aptos_coin".to_string(),
                name: "AptosCoin".to_string(),
                generic_type_params: vec![],
            })],
            arguments: vec![
                Value::String(
                    "0xcbed0130acb69de816dfe70e637116aeecde8f171441445d236f6b25665d62fa"
                        .to_string(),
                ), // Account address
            ],
        };

        let result = client.view_function(view_request).await;
        assert!(
            result.is_ok(),
            "View function call with struct type argument should succeed"
        );

        let response = result.unwrap();
        let balance = response.into_inner();
        let balance_value = serde_json::from_value::<Vec<String>>(balance).unwrap();
        assert!(
            balance_value.len() == 1,
            "Balance should be a vector with one element"
        );
    }

    #[tokio::test]
    async fn test_view_function_with_no_type_arguments() {
        let builder = AptosClientBuilder::new(AptosNetwork::testnet());
        let client = builder.build();

        // Test view function with no type arguments
        let view_request = ViewRequest {
            function: "0x1::timestamp::now_seconds".to_string(),
            type_arguments: vec![],
            arguments: vec![],
        };

        let result = client.view_function(view_request).await;
        assert!(
            result.is_ok(),
            "View function call with no type arguments should succeed"
        );

        let response = result.unwrap();
        let timestamp = response.into_inner();
        let timestamp_value = serde_json::from_value::<Vec<String>>(timestamp).unwrap();
        let timestamp_value_str = timestamp_value[0].clone();
        let timestamp_value_u64 = timestamp_value_str.parse::<u64>().unwrap();
        assert!(
            timestamp_value_u64 > 0,
            "Timestamp should be a positive number"
        );
    }

    #[tokio::test]
    async fn test_view_function_with_address_argument() {
        let builder = AptosClientBuilder::new(AptosNetwork::testnet());
        let client = builder.build();

        // Test view function with address argument
        let view_request = ViewRequest {
            function: "0x1::account::get_sequence_number".to_string(),
            type_arguments: vec![],
            arguments: vec![
                Value::String("0x1".to_string()), // Account address
            ],
        };

        let result = client.view_function(view_request).await;
        assert!(
            result.is_ok(),
            "View function call with address argument should succeed"
        );

        let response = result.unwrap();
        let sequence_number = response.into_inner();
        let sequence_number_value = serde_json::from_value::<Vec<String>>(sequence_number).unwrap();
        let sequence_number_value_str = sequence_number_value[0].clone();
        let sequence_number_value_u64 = sequence_number_value_str.parse::<u64>().unwrap();
        assert!(
            sequence_number_value_u64 == 0,
            "Sequence number should be 0"
        );
    }

    #[tokio::test]
    async fn test_view_function_with_account_exists_check() {
        let builder = AptosClientBuilder::new(AptosNetwork::testnet());
        let client = builder.build();

        // Test view function to check if account exists
        let view_request = ViewRequest {
            function: "0x1::account::exists_at".to_string(),
            type_arguments: vec![],
            arguments: vec![
                Value::String("0x1".to_string()), // Address as string
            ],
        };

        let result = client.view_function(view_request).await;
        assert!(
            result.is_ok(),
            "View function call to check account existence should succeed"
        );

        let response = result.unwrap();
        let exists = response.into_inner();
        assert!(exists.is_array(), "Exists should be an array");
    }

    #[tokio::test]
    async fn test_view_function_error_handling() {
        let builder = AptosClientBuilder::new(AptosNetwork::testnet());
        let client = builder.build();

        // Test with invalid function name
        let view_request = ViewRequest {
            function: "0x1::nonexistent::function".to_string(),
            type_arguments: vec![],
            arguments: vec![],
        };

        let result = client.view_function(view_request).await;
        assert!(result.is_err(), "Invalid function should return error");
    }

    // Note: The following types are NOT supported in view functions due to API limitations:
    // - MoveType::Vector (fails with Reference/GenericTypeParam conversion errors)
    // - MoveType::Bool, MoveType::U64, MoveType::Address as type arguments (not expected by functions)
    // - Functions with generic type parameters that resolve to references
    //
    // Only struct type arguments (like for coin::balance) and functions with no type arguments
    // are reliably supported in the current API implementation.
}
