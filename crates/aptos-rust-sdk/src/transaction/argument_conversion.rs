//! Type-safe argument conversion for transactions
//!
//! This module provides conversion utilities to turn Rust types into the byte representations
//! expected by Aptos Move functions.

use super::IntoTransactionArgument;
use aptos_rust_sdk_types::{api_types::address::AccountAddress, AptosResult};
use thiserror::Error;

/// Errors that can occur during argument conversion
#[derive(Error, Debug, Clone)]
pub enum ConversionError {
    #[error("Serialization failed: {message}")]
    SerializationFailed { message: String },
    
    #[error("Unsupported type: {type_name}")]
    UnsupportedType { type_name: String },
    
    #[error("Value out of range for target type: {value}")]
    ValueOutOfRange { value: String },
}

/// Trait for types that can be converted to transaction arguments
pub trait TransactionArgumentConvert {
    fn to_transaction_argument(&self) -> Result<Vec<u8>, ConversionError>;
}

// Implement IntoTransactionArgument for common types
impl IntoTransactionArgument for u8 {
    fn into_transaction_argument(self) -> AptosResult<Vec<u8>> {
        Ok(aptos_bcs::to_bytes(&self)?)
    }
}

impl IntoTransactionArgument for u16 {
    fn into_transaction_argument(self) -> AptosResult<Vec<u8>> {
        Ok(aptos_bcs::to_bytes(&self)?)
    }
}

impl IntoTransactionArgument for u32 {
    fn into_transaction_argument(self) -> AptosResult<Vec<u8>> {
        Ok(aptos_bcs::to_bytes(&self)?)
    }
}

impl IntoTransactionArgument for u64 {
    fn into_transaction_argument(self) -> AptosResult<Vec<u8>> {
        Ok(aptos_bcs::to_bytes(&self)?)
    }
}

impl IntoTransactionArgument for u128 {
    fn into_transaction_argument(self) -> AptosResult<Vec<u8>> {
        Ok(aptos_bcs::to_bytes(&self)?)
    }
}

impl IntoTransactionArgument for bool {
    fn into_transaction_argument(self) -> AptosResult<Vec<u8>> {
        Ok(aptos_bcs::to_bytes(&self)?)
    }
}

impl IntoTransactionArgument for AccountAddress {
    fn into_transaction_argument(self) -> AptosResult<Vec<u8>> {
        Ok(aptos_bcs::to_bytes(&self)?)
    }
}

impl IntoTransactionArgument for &AccountAddress {
    fn into_transaction_argument(self) -> AptosResult<Vec<u8>> {
        Ok(aptos_bcs::to_bytes(self)?)
    }
}

impl IntoTransactionArgument for String {
    fn into_transaction_argument(self) -> AptosResult<Vec<u8>> {
        Ok(aptos_bcs::to_bytes(&self.into_bytes())?)
    }
}

impl IntoTransactionArgument for &str {
    fn into_transaction_argument(self) -> AptosResult<Vec<u8>> {
        Ok(aptos_bcs::to_bytes(&self.as_bytes())?)
    }
}

impl IntoTransactionArgument for Vec<u8> {
    fn into_transaction_argument(self) -> AptosResult<Vec<u8>> {
        Ok(aptos_bcs::to_bytes(&self)?)
    }
}

impl IntoTransactionArgument for &[u8] {
    fn into_transaction_argument(self) -> AptosResult<Vec<u8>> {
        Ok(aptos_bcs::to_bytes(&self)?)
    }
}

// Implement for vectors of supported types (excluding Vec<u8> which has its own implementation)
impl IntoTransactionArgument for Vec<u64> {
    fn into_transaction_argument(self) -> AptosResult<Vec<u8>> {
        Ok(aptos_bcs::to_bytes(&self)?)
    }
}

impl IntoTransactionArgument for Vec<AccountAddress> {
    fn into_transaction_argument(self) -> AptosResult<Vec<u8>> {
        Ok(aptos_bcs::to_bytes(&self)?)
    }
}

impl IntoTransactionArgument for Vec<String> {
    fn into_transaction_argument(self) -> AptosResult<Vec<u8>> {
        let byte_vectors: Vec<Vec<u8>> = self.into_iter().map(|s| s.into_bytes()).collect();
        Ok(aptos_bcs::to_bytes(&byte_vectors)?)
    }
}

/// Utility functions for common conversion patterns
pub struct ArgumentConverter;

impl ArgumentConverter {
    /// Convert a string address to AccountAddress and then to transaction argument
    pub fn address_from_string(addr: &str) -> AptosResult<Vec<u8>> {
        use std::str::FromStr;
        let account_address = AccountAddress::from_str(addr)
            .map_err(|e| anyhow::anyhow!("Invalid address format: {}", e))?;
        account_address.into_transaction_argument()
    }
    
    /// Convert a coin amount (with decimals) to the base units expected by Move
    pub fn coin_amount(amount: f64, decimals: u8) -> AptosResult<Vec<u8>> {
        let multiplier = 10u64.pow(decimals as u32);
        let base_amount = (amount * multiplier as f64) as u64;
        base_amount.into_transaction_argument()
    }
    
    /// Convert a vector of strings to a vector of byte vectors
    pub fn string_vector(strings: Vec<String>) -> AptosResult<Vec<u8>> {
        let byte_vectors: Vec<Vec<u8>> = strings.into_iter()
            .map(|s| s.into_bytes())
            .collect();
        Ok(aptos_bcs::to_bytes(&byte_vectors)?)
    }
    
    /// Convert an optional value (None becomes empty bytes)
    pub fn optional<T>(value: Option<T>) -> AptosResult<Vec<u8>>
    where
        T: IntoTransactionArgument,
    {
        match value {
            Some(v) => v.into_transaction_argument(),
            None => Ok(aptos_bcs::to_bytes(&Vec::<u8>::new())?),
        }
    }
}

/// Helper macro for implementing common conversions
#[macro_export]
macro_rules! impl_transaction_argument {
    ($type:ty) => {
        impl IntoTransactionArgument for $type {
            fn into_transaction_argument(self) -> AptosResult<Vec<u8>> {
                Ok(aptos_bcs::to_bytes(&self)?)
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use aptos_rust_sdk_types::api_types::address::AccountAddress;
    
    #[test]
    fn test_basic_type_conversions() {
        // Test primitive types
        assert!(42u8.into_transaction_argument().is_ok());
        assert!(1000u64.into_transaction_argument().is_ok());
        assert!(true.into_transaction_argument().is_ok());
        
        // Test address
        let addr = AccountAddress::ZERO;
        assert!(addr.into_transaction_argument().is_ok());
        
        // Test string
        assert!("hello".into_transaction_argument().is_ok());
        assert!(String::from("world").into_transaction_argument().is_ok());
        
        // Test byte vector
        let byte_vec = vec![1u8, 2, 3, 4];
        assert!(byte_vec.into_transaction_argument().is_ok());
    }
    
    #[test]
    fn test_vector_conversions() {
        let numbers = vec![1u64, 2u64, 3u64];
        assert!(numbers.into_transaction_argument().is_ok());
        
        let addresses = vec![AccountAddress::ZERO, AccountAddress::ONE];
        assert!(addresses.into_transaction_argument().is_ok());
        
        let strings = vec!["hello".to_string(), "world".to_string()];
        assert!(strings.into_transaction_argument().is_ok());
    }
    
    #[test]
    fn test_argument_converter() {
        // Test address conversion
        assert!(ArgumentConverter::address_from_string("0x1").is_ok());
        
        // Test coin amount conversion
        let amount = ArgumentConverter::coin_amount(1.5, 8).unwrap();
        assert!(!amount.is_empty());
        
        // Test string vector
        let strings = vec!["hello".to_string(), "world".to_string()];
        assert!(ArgumentConverter::string_vector(strings).is_ok());
        
        // Test optional
        assert!(ArgumentConverter::optional(Some(42u64)).is_ok());
        assert!(ArgumentConverter::optional::<u64>(None).is_ok());
    }
    
    #[test]
    fn test_serialization_roundtrip() {
        // Test that we can serialize and the output is reasonable
        let value = 42u64;
        let serialized_bytes = value.into_transaction_argument().unwrap();
        
        // Should be able to deserialize back
        let deserialized: u64 = aptos_bcs::from_bytes(&serialized_bytes).unwrap();
        assert_eq!(value, deserialized);
    }
}