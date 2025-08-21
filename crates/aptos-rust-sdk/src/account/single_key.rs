//! Single-key account implementation for Ed25519 signatures

use super::Account;
use aptos_crypto::{
    ed25519::{Ed25519PrivateKey, Ed25519PublicKey, Ed25519Signature},
    traits::{Signature, Uniform},
};
use aptos_rust_sdk_types::{
    api_types::{
        address::AccountAddress,
        transaction_authenticator::AuthenticationKey,
    },
    AptosResult,
};
use serde::{Deserialize, Serialize};

/// A single-key account using Ed25519 cryptography
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SingleKeyAccount {
    /// The Ed25519 private key for this account
    private_key: Ed25519PrivateKey,
    /// The corresponding public key
    public_key: Ed25519PublicKey,
    /// The authentication key derived from the public key
    auth_key: AuthenticationKey,
    /// The account address derived from the authentication key
    address: AccountAddress,
}

impl SingleKeyAccount {
    /// Create a new SingleKeyAccount from an Ed25519 private key
    pub fn from_private_key(private_key: Ed25519PrivateKey) -> AptosResult<Self> {
        let public_key = Ed25519PublicKey::from(&private_key);
        let auth_key = AuthenticationKey::ed25519(&public_key);
        let address = auth_key.account_address();
        
        Ok(Self {
            private_key,
            public_key,
            auth_key,
            address,
        })
    }
    
    /// Generate a new random SingleKeyAccount
    pub fn generate() -> AptosResult<Self> {
        let private_key = Ed25519PrivateKey::generate(&mut rand::rngs::OsRng);
        Self::from_private_key(private_key)
    }
    
    /// Get the private key (be careful with this!)
    pub fn private_key(&self) -> &Ed25519PrivateKey {
        &self.private_key
    }
    
    /// Get the public key
    pub fn public_key(&self) -> &Ed25519PublicKey {
        &self.public_key
    }
    
    /// Export the private key as a hex string
    pub fn private_key_hex(&self) -> String {
        format!("0x{}", hex::encode(self.private_key.to_bytes()))
    }
    
    /// Export the public key as a hex string  
    pub fn public_key_hex(&self) -> String {
        format!("0x{}", hex::encode(self.public_key.to_bytes()))
    }
}

impl Account for SingleKeyAccount {
    fn address(&self) -> AccountAddress {
        self.address
    }
    
    fn auth_key(&self) -> AuthenticationKey {
        self.auth_key
    }
    
    fn sign_message(&self, message: &[u8]) -> AptosResult<Vec<u8>> {
        let signature = self.private_key.sign_message(message);
        Ok(signature.to_bytes().to_vec())
    }
    
    fn verify_signature(&self, message: &[u8], signature_bytes: &[u8]) -> AptosResult<bool> {
        let signature = Ed25519Signature::try_from(signature_bytes)
            .map_err(|e| anyhow::anyhow!("Invalid signature format: {}", e))?;
            
        // For verification, we need to use the lower-level verification since the traits require CryptoHash
        // Let's use the public key's verify method directly
        let result = signature.verify_arbitrary_msg(message, &self.public_key);
        Ok(result.is_ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_generate_single_key_account() {
        let account = SingleKeyAccount::generate().unwrap();
        
        // Test that we can get basic properties
        let _address = account.address();
        let _auth_key = account.auth_key();
        let _private_key = account.private_key();
        let _public_key = account.public_key();
    }
    
    #[test]
    fn test_sign_and_verify() {
        let account = SingleKeyAccount::generate().unwrap();
        let message = b"test message";
        
        // Sign the message
        let signature = account.sign_message(message).unwrap();
        
        // Verify the signature
        let is_valid = account.verify_signature(message, &signature).unwrap();
        assert!(is_valid);
        
        // Verify with wrong message should fail
        let wrong_message = b"wrong message";
        let is_valid_wrong = account.verify_signature(wrong_message, &signature).unwrap();
        assert!(!is_valid_wrong);
    }
    
    #[test]
    fn test_from_known_private_key() {
        // Use the same test key from the examples
        let private_key_bytes = hex::decode("4aeeeb3f286caa91984d4a16d424786c7aa26947050b00e84ab7033f2aab0c2d").unwrap();
        let private_key = Ed25519PrivateKey::try_from(private_key_bytes.as_slice()).unwrap();
        
        let account = SingleKeyAccount::from_private_key(private_key).unwrap();
        
        // The address should be deterministic
        let address_str = account.address().to_string();
        assert!(!address_str.is_empty());
    }
    
    #[test]
    fn test_hex_export() {
        let account = SingleKeyAccount::generate().unwrap();
        
        let private_hex = account.private_key_hex();
        let public_hex = account.public_key_hex();
        
        assert!(private_hex.starts_with("0x"));
        assert!(public_hex.starts_with("0x"));
        assert_eq!(private_hex.len(), 66); // 0x + 64 hex chars
        assert_eq!(public_hex.len(), 66);  // 0x + 64 hex chars
    }
}