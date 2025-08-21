//! Fluent transaction builder implementation

use super::{FluentTransactionBuilder, IntoTransactionArgument};
use aptos_rust_sdk_types::{
    api_types::{
        address::AccountAddress,
        chain_id::ChainId,
        module_id::ModuleId,
        transaction::{EntryFunction, RawTransaction, TransactionPayload},
        type_tag::TypeTag,
    },
};
use std::str::FromStr;
use thiserror::Error;

/// Errors that can occur during transaction building
#[derive(Error, Debug, Clone)]
pub enum TransactionBuilderError {
    #[error("Missing required field: {field}")]
    MissingField { field: String },
    
    #[error("Invalid module address: {address}")]
    InvalidModuleAddress { address: String },
    
    #[error("Invalid type tag: {type_tag}")]
    InvalidTypeTag { type_tag: String },
    
    #[error("Argument conversion error: {message}")]
    ArgumentConversion { message: String },
    
    #[error("Invalid transaction configuration: {message}")]
    InvalidConfiguration { message: String },
    
    #[error("Chain ID mismatch: expected {expected:?}, got {actual:?}")]
    ChainIdMismatch { expected: ChainId, actual: ChainId },
}

/// Builder for constructing Aptos transactions with a fluent API
#[derive(Debug, Clone)]
pub struct TransactionBuilder {
    sender: Option<AccountAddress>,
    sequence_number: Option<u64>,
    payload: Option<TransactionPayload>,
    max_gas_amount: Option<u64>,
    gas_unit_price: Option<u64>,
    expiration_timestamp_secs: Option<u64>,
    chain_id: Option<ChainId>,
}

impl Default for TransactionBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl TransactionBuilder {
    /// Create a new transaction builder
    pub fn new() -> Self {
        Self {
            sender: None,
            sequence_number: None,
            payload: None,
            max_gas_amount: None,
            gas_unit_price: None,
            expiration_timestamp_secs: None,
            chain_id: None,
        }
    }
    
    /// Create a transaction builder with sensible defaults for the given network
    pub fn with_defaults(chain_id: ChainId) -> Self {
        let expiration = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() + 600; // 10 minutes from now
            
        Self {
            sender: None,
            sequence_number: Some(0),
            payload: None,
            max_gas_amount: Some(100_000),
            gas_unit_price: Some(100),
            expiration_timestamp_secs: Some(expiration),
            chain_id: Some(chain_id),
        }
    }
    
    /// Set the transaction payload to an entry function call
    pub fn entry_function<M, F, A>(
        mut self,
        module: M,
        function: F,
        type_args: Vec<TypeTag>,
        args: Vec<A>,
    ) -> Result<Self, TransactionBuilderError>
    where
        M: AsRef<str>,
        F: AsRef<str>,
        A: IntoTransactionArgument,
    {
        let module_id = self.parse_module_id(module.as_ref())?;
        
        let mut converted_args = Vec::new();
        for arg in args {
            let bytes = arg.into_transaction_argument()
                .map_err(|e| TransactionBuilderError::ArgumentConversion { 
                    message: e.to_string() 
                })?;
            converted_args.push(bytes);
        }
        
        let entry_function = EntryFunction::new(
            module_id,
            function.as_ref().to_string(),
            type_args,
            converted_args,
        );
        
        self.payload = Some(TransactionPayload::EntryFunction(entry_function));
        Ok(self)
    }
    
    /// Set the transaction payload to a script
    /// NOTE: Script construction is not currently supported due to private fields
    /// This will be implemented in a future version
    pub fn script<A>(
        self,
        _code: Vec<u8>,
        _type_args: Vec<TypeTag>,
        _args: Vec<A>,
    ) -> Result<Self, TransactionBuilderError>
    where
        A: IntoTransactionArgument,
    {
        Err(TransactionBuilderError::InvalidConfiguration {
            message: "Script transactions are not yet supported. Use entry_function instead.".to_string(),
        })
    }
    
    /// Convenience method for simple coin transfers
    pub fn transfer(
        self,
        to: AccountAddress,
        amount: u64,
    ) -> Result<Self, TransactionBuilderError> {
        use crate::transaction::IntoTransactionArgument;
        
        // Convert arguments individually 
        let to_bytes = to.into_transaction_argument()
            .map_err(|e| TransactionBuilderError::ArgumentConversion { 
                message: e.to_string() 
            })?;
        let amount_bytes = amount.into_transaction_argument()
            .map_err(|e| TransactionBuilderError::ArgumentConversion { 
                message: e.to_string() 
            })?;
        
        // Create entry function directly to avoid type conflicts
        let module_id = self.parse_module_id("0x1::aptos_account")?;
        let entry_function = EntryFunction::new(
            module_id,
            "transfer".to_string(),
            vec![], // no type arguments
            vec![to_bytes, amount_bytes],
        );
        
        let mut builder = self;
        builder.payload = Some(TransactionPayload::EntryFunction(entry_function));
        Ok(builder)
    }
    
    /// Build the final RawTransaction
    pub fn build(self) -> Result<RawTransaction, TransactionBuilderError> {
        let sender = self.sender.ok_or(TransactionBuilderError::MissingField {
            field: "sender".to_string(),
        })?;
        
        let sequence_number = self.sequence_number.ok_or(TransactionBuilderError::MissingField {
            field: "sequence_number".to_string(),
        })?;
        
        let payload = self.payload.ok_or(TransactionBuilderError::MissingField {
            field: "payload".to_string(),
        })?;
        
        let max_gas_amount = self.max_gas_amount.ok_or(TransactionBuilderError::MissingField {
            field: "max_gas_amount".to_string(),
        })?;
        
        let gas_unit_price = self.gas_unit_price.ok_or(TransactionBuilderError::MissingField {
            field: "gas_unit_price".to_string(),
        })?;
        
        let expiration_timestamp_secs = self.expiration_timestamp_secs.ok_or(TransactionBuilderError::MissingField {
            field: "expiration_timestamp_secs".to_string(),
        })?;
        
        let chain_id = self.chain_id.ok_or(TransactionBuilderError::MissingField {
            field: "chain_id".to_string(),
        })?;
        
        Ok(RawTransaction::new(
            sender,
            sequence_number,
            payload,
            max_gas_amount,
            gas_unit_price,
            expiration_timestamp_secs,
            chain_id,
        ))
    }
    
    /// Parse a module ID from string (e.g., "0x1::aptos_account")
    fn parse_module_id(&self, module_str: &str) -> Result<ModuleId, TransactionBuilderError> {
        let parts: Vec<&str> = module_str.split("::").collect();
        if parts.len() != 2 {
            return Err(TransactionBuilderError::InvalidModuleAddress {
                address: module_str.to_string(),
            });
        }
        
        let address_part = parts[0];
        let name_part = parts[1];
        
        // Both parts must be non-empty
        if address_part.is_empty() || name_part.is_empty() {
            return Err(TransactionBuilderError::InvalidModuleAddress {
                address: module_str.to_string(),
            });
        }
        
        let address = AccountAddress::from_str(address_part)
            .map_err(|_| TransactionBuilderError::InvalidModuleAddress {
                address: module_str.to_string(),
            })?;
        
        Ok(ModuleId::new(address, name_part.to_string()))
    }
}

impl FluentTransactionBuilder for TransactionBuilder {
    fn sender(mut self, sender: AccountAddress) -> Self {
        self.sender = Some(sender);
        self
    }
    
    fn sequence_number(mut self, sequence: u64) -> Self {
        self.sequence_number = Some(sequence);
        self
    }
    
    fn max_gas_amount(mut self, gas: u64) -> Self {
        self.max_gas_amount = Some(gas);
        self
    }
    
    fn gas_unit_price(mut self, price: u64) -> Self {
        self.gas_unit_price = Some(price);
        self
    }
    
    fn expiration_timestamp_secs(mut self, timestamp: u64) -> Self {
        self.expiration_timestamp_secs = Some(timestamp);
        self
    }
    
    fn chain_id(mut self, chain_id: ChainId) -> Self {
        self.chain_id = Some(chain_id);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aptos_rust_sdk_types::api_types::address::AccountAddress;
    use aptos_rust_sdk_types::api_types::chain_id::ChainId;
    
    #[test]
    fn test_transaction_builder_basic() {
        let sender = AccountAddress::ZERO;
        let builder = TransactionBuilder::new()
            .sender(sender)
            .sequence_number(1)
            .max_gas_amount(1000)
            .gas_unit_price(100)
            .chain_id(ChainId::Testnet)
            .expiration_timestamp_secs(1234567890);
            
        // Test that we can build a transaction (will fail due to missing payload)
        let result = builder.build();
        assert!(result.is_err());
        
        match result.unwrap_err() {
            TransactionBuilderError::MissingField { field } => {
                assert_eq!(field, "payload");
            }
            _ => panic!("Expected MissingField error for payload"),
        }
    }
    
    #[test]
    fn test_with_defaults() {
        let builder = TransactionBuilder::with_defaults(ChainId::Testnet);
        
        // Should have defaults set
        assert!(builder.sequence_number.is_some());
        assert!(builder.max_gas_amount.is_some());
        assert!(builder.gas_unit_price.is_some());
        assert!(builder.expiration_timestamp_secs.is_some());
        assert_eq!(builder.chain_id, Some(ChainId::Testnet));
    }
    
    #[test]
    fn test_parse_module_id() {
        let builder = TransactionBuilder::new();
        
        let module_id = builder.parse_module_id("0x1::aptos_account").unwrap();
        assert_eq!(module_id.address(), &AccountAddress::ONE);
        assert_eq!(module_id.name(), "aptos_account");
        
        // Test invalid format
        assert!(builder.parse_module_id("invalid").is_err());
        assert!(builder.parse_module_id("0x1::").is_err());
        assert!(builder.parse_module_id("::module").is_err());
    }
    
    #[test]
    fn test_transfer_convenience_method() {
        let sender = AccountAddress::ZERO;
        let recipient = AccountAddress::ONE;
        let amount = 1000000u64;
        
        let result = TransactionBuilder::with_defaults(ChainId::Testnet)
            .sender(sender)
            .transfer(recipient, amount);
        
        // Should succeed in creating the entry function
        assert!(result.is_ok());
        let builder = result.unwrap();
        assert!(builder.payload.is_some());
    }
}