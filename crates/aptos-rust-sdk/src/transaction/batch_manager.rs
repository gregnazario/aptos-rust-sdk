//! Batch Transaction Manager
//!
//! High-level interface for managing batch transaction processing with automatic
//! batching, retry logic, and progress monitoring.

use crate::client::rest_api::AptosFullnodeClient;
use aptos_rust_sdk_types::api_types::batch::{
    BatchTransactionRequest, BatchStatusResponse, 
    BatchConfig, BatchTransactionBuilder, BatchPriority,
    TransactionExecutionStatus
};
use aptos_rust_sdk_types::api_types::transaction::SignedTransaction;
use aptos_rust_sdk_types::AptosResult;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use uuid::Uuid;

/// High-level batch transaction manager
#[derive(Debug)]
pub struct BatchTransactionManager {
    client: AptosFullnodeClient,
    config: BatchConfig,
    active_batches: Arc<RwLock<HashMap<String, BatchInfo>>>,
}

/// Information about an active batch
#[derive(Debug, Clone)]
struct BatchInfo {
    batch_id: String,
    submitted_at: u64,
    transaction_count: usize,
    priority: BatchPriority,
}

/// Result of batch submission
#[derive(Debug, Clone)]
pub struct BatchSubmissionResult {
    pub batch_id: String,
    pub submitted_count: usize,
    pub failed_count: usize,
    pub success_rate: f32,
}

/// Progress callback for batch monitoring
pub type ProgressCallback = Box<dyn Fn(&BatchStatusResponse) + Send + Sync>;

impl BatchTransactionManager {
    /// Create a new batch transaction manager
    pub fn new(client: AptosFullnodeClient) -> Self {
        Self {
            client,
            config: BatchConfig::default(),
            active_batches: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Create a new batch transaction manager with custom configuration
    pub fn with_config(client: AptosFullnodeClient, config: BatchConfig) -> Self {
        Self {
            client,
            config,
            active_batches: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Submit a batch of transactions with automatic configuration
    pub async fn submit_batch(
        &self,
        transactions: Vec<SignedTransaction>,
        priority: Option<BatchPriority>,
    ) -> AptosResult<BatchSubmissionResult> {
        // Generate batch ID
        let batch_id = Uuid::new_v4().to_string();
        
        // Build batch request
        let mut builder = BatchTransactionBuilder::new()
            .add_transactions(transactions.clone())
            .with_batch_id(batch_id.clone());
            
        if let Some(p) = priority.clone() {
            builder = builder.with_priority(p);
        }
        
        let batch_request = builder.build();
        
        // Submit batch
        let response = self.client.submit_batch_transactions(batch_request).await?;
        let batch_response = response.into_inner();
        
        // Track the batch
        let batch_info = BatchInfo {
            batch_id: batch_id.clone(),
            submitted_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            transaction_count: transactions.len(),
            priority: priority.unwrap_or_default(),
        };
        
        self.active_batches.write().await.insert(batch_id.clone(), batch_info);
        
        Ok(BatchSubmissionResult {
            batch_id,
            submitted_count: batch_response.submitted_count as usize,
            failed_count: batch_response.failed_count as usize,
            success_rate: if batch_response.submitted_count + batch_response.failed_count > 0 {
                batch_response.submitted_count as f32 / 
                (batch_response.submitted_count + batch_response.failed_count) as f32 * 100.0
            } else {
                0.0
            },
        })
    }

    /// Submit transactions with automatic batching based on configuration
    pub async fn submit_with_auto_batching(
        &self,
        transactions: Vec<SignedTransaction>,
        priority: Option<BatchPriority>,
    ) -> AptosResult<Vec<BatchSubmissionResult>> {
        if !self.config.auto_batching_enabled {
            // Submit as single batch
            let result = self.submit_batch(transactions, priority).await?;
            return Ok(vec![result]);
        }
        
        // Split into multiple batches based on max_batch_size
        let mut results = Vec::new();
        
        for chunk in transactions.chunks(self.config.max_batch_size) {
            let result = self.submit_batch(chunk.to_vec(), priority.clone()).await?;
            results.push(result);
            
            // Add delay between batches if configured
            if self.config.max_batch_wait_time_ms > 0 {
                tokio::time::sleep(tokio::time::Duration::from_millis(
                    self.config.max_batch_wait_time_ms
                )).await;
            }
        }
        
        Ok(results)
    }

    /// Wait for batch completion with progress monitoring
    pub async fn wait_for_batch_completion(
        &self,
        batch_id: &str,
        progress_callback: Option<ProgressCallback>,
    ) -> AptosResult<BatchStatusResponse> {
        let poll_interval = 1000; // 1 second
        let max_polls = 300; // 5 minutes max
        
        for _poll_count in 0..max_polls {
            let status_response = self.client.get_batch_status(batch_id, true).await?;
            let status = status_response.into_inner();
            
            // Call progress callback if provided
            if let Some(ref callback) = progress_callback {
                callback(&status);
            }
            
            if status.is_complete() {
                // Remove from active batches
                self.active_batches.write().await.remove(batch_id);
                return Ok(status);
            }
            
            tokio::time::sleep(tokio::time::Duration::from_millis(poll_interval)).await;
        }
        
        Err(anyhow::anyhow!("Batch completion timed out for batch {}", batch_id).into())
    }

    /// Get status of all active batches
    pub async fn get_active_batches(&self) -> HashMap<String, BatchInfo> {
        self.active_batches.read().await.clone()
    }

    /// Cancel a batch if supported
    pub async fn cancel_batch(&self, batch_id: &str) -> AptosResult<()> {
        self.client.cancel_batch(batch_id).await?;
        self.active_batches.write().await.remove(batch_id);
        Ok(())
    }

    /// Get batch processing statistics
    pub async fn get_batch_statistics(&self) -> BatchStatistics {
        let active_batches = self.active_batches.read().await;
        let total_active = active_batches.len();
        let total_transactions = active_batches.values()
            .map(|b| b.transaction_count)
            .sum::<usize>();
            
        BatchStatistics {
            total_active_batches: total_active,
            total_active_transactions: total_transactions,
            average_batch_size: if total_active > 0 {
                total_transactions as f32 / total_active as f32
            } else {
                0.0
            },
        }
    }

    /// Update batch configuration
    pub fn update_config(&mut self, config: BatchConfig) {
        self.config = config;
    }

    /// Get current configuration
    pub fn get_config(&self) -> &BatchConfig {
        &self.config
    }

    /// Submit and wait for completion in one call
    pub async fn submit_and_wait(
        &self,
        transactions: Vec<SignedTransaction>,
        priority: Option<BatchPriority>,
        progress_callback: Option<ProgressCallback>,
    ) -> AptosResult<(BatchSubmissionResult, BatchStatusResponse)> {
        let submission_result = self.submit_batch(transactions, priority).await?;
        let completion_result = self.wait_for_batch_completion(
            &submission_result.batch_id, 
            progress_callback
        ).await?;
        
        Ok((submission_result, completion_result))
    }

    /// Retry failed transactions from a completed batch
    pub async fn retry_failed_transactions(
        &self,
        batch_id: &str,
    ) -> AptosResult<Option<BatchSubmissionResult>> {
        let status_response = self.client.get_batch_status(batch_id, true).await?;
        let status = status_response.into_inner();
        
        if let Some(transaction_results) = status.transaction_results {
            let failed_transactions: Vec<_> = transaction_results
                .into_iter()
                .filter(|r| r.execution_status == TransactionExecutionStatus::Failed)
                .collect();
                
            if failed_transactions.is_empty() {
                return Ok(None);
            }
            
            // For a real implementation, we would need to reconstruct the failed transactions
            // This is a placeholder showing the pattern
            println!("Found {} failed transactions to retry", failed_transactions.len());
            
            // In a real implementation, you would:
            // 1. Extract the original transaction data
            // 2. Reconstruct SignedTransaction objects
            // 3. Submit them as a new batch
            
            Ok(None) // Placeholder
        } else {
            Err(anyhow::anyhow!("Batch status does not include transaction details").into())
        }
    }
}

/// Statistics about batch processing
#[derive(Debug, Clone)]
pub struct BatchStatistics {
    pub total_active_batches: usize,
    pub total_active_transactions: usize,
    pub average_batch_size: f32,
}

/// Builder for creating BatchTransactionManager with fluent API
pub struct BatchManagerBuilder {
    client: AptosFullnodeClient,
    config: BatchConfig,
}

impl BatchManagerBuilder {
    /// Create a new builder
    pub fn new(client: AptosFullnodeClient) -> Self {
        Self {
            client,
            config: BatchConfig::default(),
        }
    }

    /// Set maximum batch size
    pub fn with_max_batch_size(mut self, size: usize) -> Self {
        self.config.max_batch_size = size;
        self
    }

    /// Enable or disable automatic batching
    pub fn with_auto_batching(mut self, enabled: bool) -> Self {
        self.config.auto_batching_enabled = enabled;
        self
    }

    /// Set batch wait time
    pub fn with_batch_wait_time(mut self, wait_time_ms: u64) -> Self {
        self.config.max_batch_wait_time_ms = wait_time_ms;
        self
    }

    /// Build the batch manager
    pub fn build(self) -> BatchTransactionManager {
        BatchTransactionManager::with_config(self.client, self.config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::builder::AptosClientBuilder;
    use crate::client::config::AptosNetwork;

    #[tokio::test]
    async fn test_batch_manager_creation() {
        let client = AptosClientBuilder::new(AptosNetwork::testnet()).build();
        let manager = BatchTransactionManager::new(client);
        
        let stats = manager.get_batch_statistics().await;
        assert_eq!(stats.total_active_batches, 0);
        assert_eq!(stats.total_active_transactions, 0);
    }

    #[tokio::test]
    async fn test_batch_manager_builder() {
        let client = AptosClientBuilder::new(AptosNetwork::testnet()).build();
        let manager = BatchManagerBuilder::new(client)
            .with_max_batch_size(50)
            .with_auto_batching(true)
            .with_batch_wait_time(500)
            .build();
        
        assert_eq!(manager.get_config().max_batch_size, 50);
        assert!(manager.get_config().auto_batching_enabled);
        assert_eq!(manager.get_config().max_batch_wait_time_ms, 500);
    }

    #[tokio::test]
    async fn test_batch_statistics() {
        let client = AptosClientBuilder::new(AptosNetwork::testnet()).build();
        let manager = BatchTransactionManager::new(client);
        
        let stats = manager.get_batch_statistics().await;
        assert_eq!(stats.average_batch_size, 0.0);
    }
}