//! Extended account data types for comprehensive account operations

use crate::api_types::{address::AccountAddress, type_tag::TypeTag};
use serde::{Deserialize, Serialize};

/// Account information including metadata and state
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountInfo {
    /// The account address
    pub address: AccountAddress,
    /// Current sequence number for transactions
    pub sequence_number: u64,
    /// Authentication key for the account
    pub authentication_key: String,
}

/// Account module information
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountModule {
    /// The module bytecode
    #[serde(with = "serde_bytes")]
    pub bytecode: Vec<u8>,
    /// The Address/Module ID
    pub abi: Option<serde_json::Value>,
}

/// Account event filter parameters
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventFilterParams {
    /// Event type to filter by
    pub event_type: Option<String>,
    /// Minimum sequence number
    pub start: Option<u64>,
    /// Maximum number of events to return
    pub limit: Option<u16>,
}

/// Account transaction history parameters
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionHistoryParams {
    /// Starting version number
    pub start: Option<u64>,
    /// Maximum number of transactions to return
    pub limit: Option<u16>,
}

/// Simplified transaction data for account history
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountTransaction {
    /// Transaction version
    pub version: u64,
    /// Transaction hash
    pub hash: String,
    /// Gas used
    pub gas_used: u64,
    /// Success status
    pub success: bool,
    /// VM status for failed transactions
    pub vm_status: Option<String>,
    /// Timestamp of transaction
    pub timestamp: Option<u64>,
}

/// Account creation request for faucet-like operations
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateAccountRequest {
    /// Address to create account for
    pub address: AccountAddress,
    /// Initial funding amount (in octas)
    pub funding_amount: Option<u64>,
}

/// Account creation response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateAccountResponse {
    /// Created account address
    pub address: AccountAddress,
    /// Transaction hash of account creation
    pub transaction_hash: String,
    /// Funding transaction hash if funded
    pub funding_transaction_hash: Option<String>,
}

/// Account balance information for multiple coin types
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountBalances {
    /// Account address
    pub address: AccountAddress,
    /// Map of coin type to balance
    pub balances: std::collections::HashMap<String, String>,
}

/// Account event data
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountEvent {
    /// Event key
    pub key: String,
    /// Sequence number
    pub sequence_number: u64,
    /// Event type
    pub type_: TypeTag,
    /// Event data (JSON representation)
    pub data: serde_json::Value,
}

/// Comprehensive account summary
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountSummary {
    /// Basic account info
    pub info: AccountInfo,
    /// All account balances
    pub balances: AccountBalances,
    /// Recent transactions count
    pub recent_transaction_count: u64,
    /// Account modules count
    pub modules_count: u64,
    /// Last transaction timestamp
    pub last_transaction_timestamp: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn test_account_info_creation() {
        let address = AccountAddress::from_str("0x1").unwrap();
        let account_info = AccountInfo {
            address,
            sequence_number: 42,
            authentication_key: "test_auth_key".to_string(),
        };

        assert_eq!(account_info.address, address);
        assert_eq!(account_info.sequence_number, 42);
        assert_eq!(account_info.authentication_key, "test_auth_key");
    }

    #[test]
    fn test_account_info_serialization() {
        let address = AccountAddress::from_str("0x1").unwrap();
        let account_info = AccountInfo {
            address,
            sequence_number: 100,
            authentication_key: "0x123abc".to_string(),
        };

        let serialized = serde_json::to_string(&account_info).unwrap();
        let deserialized: AccountInfo = serde_json::from_str(&serialized).unwrap();

        assert_eq!(account_info, deserialized);
    }

    #[test]
    fn test_account_module_with_abi() {
        let bytecode = vec![0x1, 0x2, 0x3, 0x4];
        let abi = serde_json::json!({"functions": ["test"]});

        let module = AccountModule {
            bytecode: bytecode.clone(),
            abi: Some(abi.clone()),
        };

        assert_eq!(module.bytecode, bytecode);
        assert_eq!(module.abi, Some(abi));
    }

    #[test]
    fn test_account_module_without_abi() {
        let bytecode = vec![0xa, 0xb, 0xc];

        let module = AccountModule {
            bytecode: bytecode.clone(),
            abi: None,
        };

        assert_eq!(module.bytecode, bytecode);
        assert_eq!(module.abi, None);
    }

    #[test]
    fn test_event_filter_params_all_options() {
        let params = EventFilterParams {
            event_type: Some("0x1::coin::CoinStore".to_string()),
            start: Some(1000),
            limit: Some(50),
        };

        assert_eq!(params.event_type, Some("0x1::coin::CoinStore".to_string()));
        assert_eq!(params.start, Some(1000));
        assert_eq!(params.limit, Some(50));
    }

    #[test]
    fn test_event_filter_params_no_options() {
        let params = EventFilterParams {
            event_type: None,
            start: None,
            limit: None,
        };

        assert_eq!(params.event_type, None);
        assert_eq!(params.start, None);
        assert_eq!(params.limit, None);
    }

    #[test]
    fn test_transaction_history_params() {
        let params = TransactionHistoryParams {
            start: Some(500),
            limit: Some(25),
        };

        assert_eq!(params.start, Some(500));
        assert_eq!(params.limit, Some(25));
    }

    #[test]
    fn test_account_transaction_success() {
        let tx = AccountTransaction {
            version: 12345,
            hash: "0xabcdef".to_string(),
            gas_used: 2000,
            success: true,
            vm_status: None,
            timestamp: Some(1650000000),
        };

        assert_eq!(tx.version, 12345);
        assert_eq!(tx.hash, "0xabcdef");
        assert_eq!(tx.gas_used, 2000);
        assert!(tx.success);
        assert_eq!(tx.vm_status, None);
        assert_eq!(tx.timestamp, Some(1650000000));
    }

    #[test]
    fn test_account_transaction_failure() {
        let tx = AccountTransaction {
            version: 67890,
            hash: "0x123456".to_string(),
            gas_used: 1500,
            success: false,
            vm_status: Some("INVALID_SIGNATURE".to_string()),
            timestamp: Some(1650001000),
        };

        assert!(!tx.success);
        assert_eq!(tx.vm_status, Some("INVALID_SIGNATURE".to_string()));
    }

    #[test]
    fn test_create_account_request() {
        let address = AccountAddress::from_str("0x123").unwrap();
        let request = CreateAccountRequest {
            address,
            funding_amount: Some(100_000_000), // 1 APT
        };

        assert_eq!(request.address, address);
        assert_eq!(request.funding_amount, Some(100_000_000));
    }

    #[test]
    fn test_create_account_request_no_funding() {
        let address = AccountAddress::from_str("0x456").unwrap();
        let request = CreateAccountRequest {
            address,
            funding_amount: None,
        };

        assert_eq!(request.address, address);
        assert_eq!(request.funding_amount, None);
    }

    #[test]
    fn test_create_account_response() {
        let address = AccountAddress::from_str("0x789").unwrap();
        let response = CreateAccountResponse {
            address,
            transaction_hash: "0xabc123".to_string(),
            funding_transaction_hash: Some("0xdef456".to_string()),
        };

        assert_eq!(response.address, address);
        assert_eq!(response.transaction_hash, "0xabc123");
        assert_eq!(
            response.funding_transaction_hash,
            Some("0xdef456".to_string())
        );
    }

    #[test]
    fn test_account_balances() {
        let address = AccountAddress::from_str("0x1").unwrap();
        let mut balances = std::collections::HashMap::new();
        balances.insert(
            "0x1::aptos_coin::AptosCoin".to_string(),
            "1000000000".to_string(),
        );
        balances.insert(
            "0x1::coin::Coin<TestCoin>".to_string(),
            "500000".to_string(),
        );

        let account_balances = AccountBalances {
            address,
            balances: balances.clone(),
        };

        assert_eq!(account_balances.address, address);
        assert_eq!(account_balances.balances, balances);
        assert_eq!(account_balances.balances.len(), 2);
    }

    #[test]
    fn test_account_event() {
        let type_tag = crate::api_types::type_tag::TypeTag::U64;
        let data = serde_json::json!({"amount": 1000});

        let event = AccountEvent {
            key: "0x1234".to_string(),
            sequence_number: 5,
            type_: type_tag.clone(),
            data: data.clone(),
        };

        assert_eq!(event.key, "0x1234");
        assert_eq!(event.sequence_number, 5);
        assert_eq!(event.type_, type_tag);
        assert_eq!(event.data, data);
    }

    #[test]
    fn test_account_summary() {
        let address = AccountAddress::from_str("0x1").unwrap();
        let info = AccountInfo {
            address,
            sequence_number: 10,
            authentication_key: "test_key".to_string(),
        };

        let mut balance_map = std::collections::HashMap::new();
        balance_map.insert("APT".to_string(), "1000000".to_string());

        let balances = AccountBalances {
            address,
            balances: balance_map,
        };

        let summary = AccountSummary {
            info: info.clone(),
            balances: balances.clone(),
            recent_transaction_count: 25,
            modules_count: 3,
            last_transaction_timestamp: Some(1650000000),
        };

        assert_eq!(summary.info, info);
        assert_eq!(summary.balances, balances);
        assert_eq!(summary.recent_transaction_count, 25);
        assert_eq!(summary.modules_count, 3);
        assert_eq!(summary.last_transaction_timestamp, Some(1650000000));
    }

    #[test]
    fn test_serde_round_trip_all_types() {
        let address = AccountAddress::from_str("0x1").unwrap();

        // Test EventFilterParams
        let filter_params = EventFilterParams {
            event_type: Some("test".to_string()),
            start: Some(1),
            limit: Some(10),
        };
        let serialized = serde_json::to_string(&filter_params).unwrap();
        let _: EventFilterParams = serde_json::from_str(&serialized).unwrap();

        // Test TransactionHistoryParams
        let history_params = TransactionHistoryParams {
            start: Some(100),
            limit: Some(20),
        };
        let serialized = serde_json::to_string(&history_params).unwrap();
        let _: TransactionHistoryParams = serde_json::from_str(&serialized).unwrap();

        // Test CreateAccountRequest
        let request = CreateAccountRequest {
            address,
            funding_amount: Some(1000),
        };
        let serialized = serde_json::to_string(&request).unwrap();
        let _: CreateAccountRequest = serde_json::from_str(&serialized).unwrap();
    }

    #[test]
    fn test_edge_cases() {
        // Test with maximum values
        let tx = AccountTransaction {
            version: u64::MAX,
            hash: "0x".repeat(64),
            gas_used: u64::MAX,
            success: true,
            vm_status: None,
            timestamp: Some(u64::MAX),
        };

        let serialized = serde_json::to_string(&tx).unwrap();
        let deserialized: AccountTransaction = serde_json::from_str(&serialized).unwrap();
        assert_eq!(tx.version, deserialized.version);
        assert_eq!(tx.gas_used, deserialized.gas_used);

        // Test with empty collections
        let balances = AccountBalances {
            address: AccountAddress::from_str("0x1").unwrap(),
            balances: std::collections::HashMap::new(),
        };

        assert!(balances.balances.is_empty());

        let serialized = serde_json::to_string(&balances).unwrap();
        let _: AccountBalances = serde_json::from_str(&serialized).unwrap();
    }
}
