/// A comprehensive "Hello Blockchain" example demonstrating various Move features
module hello_blockchain::hello_blockchain {
    use std::signer;
    use std::string::{Self, String};
    use std::vector;
    use aptos_framework::timestamp;
    use aptos_framework::event;
    
    //
    // Errors
    //
    const E_NOT_INITIALIZED: u64 = 1;
    const E_ALREADY_INITIALIZED: u64 = 2;
    const E_INVALID_MESSAGE_LENGTH: u64 = 3;
    const E_MESSAGE_NOT_FOUND: u64 = 4;

    //
    // Events
    //
    #[event]
    struct MessagePosted has drop, store {
        sender: address,
        message: String,
        timestamp: u64,
    }

    #[event]
    struct GreetingUpdated has drop, store {
        old_greeting: String,
        new_greeting: String,
        updated_by: address,
    }

    //
    // Resources
    //
    
    /// Global state storing the main greeting message
    struct GreetingHolder has key {
        greeting: String,
        created_at: u64,
        update_count: u64,
    }

    /// Resource storing user-specific messages
    struct MessageBoard has key {
        messages: vector<UserMessage>,
        total_messages: u64,
    }

    /// Individual user message
    struct UserMessage has store, drop, copy {
        sender: address,
        content: String,
        timestamp: u64,
    }

    /// Statistics about contract usage
    struct ContractStats has key {
        total_greetings_updated: u64,
        total_messages_posted: u64,
        unique_users: u64,
        last_activity: u64,
    }

    //
    // Entry Functions (can be called in transactions)
    //

    /// Initialize the contract with a default greeting
    public entry fun initialize(account: &signer, initial_greeting: String) {
        let account_addr = signer::address_of(account);
        
        // Ensure not already initialized
        assert!(!exists<GreetingHolder>(account_addr), E_ALREADY_INITIALIZED);
        
        let current_time = timestamp::now_seconds();
        
        // Create the greeting holder
        move_to(account, GreetingHolder {
            greeting: initial_greeting,
            created_at: current_time,
            update_count: 0,
        });

        // Create message board
        move_to(account, MessageBoard {
            messages: vector::empty(),
            total_messages: 0,
        });

        // Create stats
        move_to(account, ContractStats {
            total_greetings_updated: 0,
            total_messages_posted: 0,
            unique_users: 1,
            last_activity: current_time,
        });
    }

    /// Update the main greeting message
    public entry fun set_greeting(account: &signer, new_greeting: String) acquires GreetingHolder, ContractStats {
        let account_addr = signer::address_of(account);
        
        // Ensure contract is initialized
        assert!(exists<GreetingHolder>(account_addr), E_NOT_INITIALIZED);
        assert!(exists<ContractStats>(account_addr), E_NOT_INITIALIZED);
        
        // Validate message length (1-200 characters)
        let greeting_length = string::length(&new_greeting);
        assert!(greeting_length > 0 && greeting_length <= 200, E_INVALID_MESSAGE_LENGTH);

        let greeting_holder = borrow_global_mut<GreetingHolder>(account_addr);
        let stats = borrow_global_mut<ContractStats>(account_addr);
        
        let old_greeting = greeting_holder.greeting;
        
        // Update greeting
        greeting_holder.greeting = new_greeting;
        greeting_holder.update_count = greeting_holder.update_count + 1;
        
        // Update stats
        stats.total_greetings_updated = stats.total_greetings_updated + 1;
        stats.last_activity = timestamp::now_seconds();

        // Emit event
        event::emit(GreetingUpdated {
            old_greeting,
            new_greeting: greeting_holder.greeting,
            updated_by: account_addr,
        });
    }

    /// Post a message to the message board
    public entry fun post_message(account: &signer, contract_owner: address, message: String) acquires MessageBoard, ContractStats {
        let sender_addr = signer::address_of(account);
        
        // Ensure contract is initialized by owner
        assert!(exists<MessageBoard>(contract_owner), E_NOT_INITIALIZED);
        assert!(exists<ContractStats>(contract_owner), E_NOT_INITIALIZED);
        
        // Validate message length (1-500 characters)
        let message_length = string::length(&message);
        assert!(message_length > 0 && message_length <= 500, E_INVALID_MESSAGE_LENGTH);

        let message_board = borrow_global_mut<MessageBoard>(contract_owner);
        let stats = borrow_global_mut<ContractStats>(contract_owner);
        let current_time = timestamp::now_seconds();
        
        // Create user message
        let user_message = UserMessage {
            sender: sender_addr,
            content: message,
            timestamp: current_time,
        };
        
        // Add to message board
        vector::push_back(&mut message_board.messages, user_message);
        message_board.total_messages = message_board.total_messages + 1;
        
        // Update stats
        stats.total_messages_posted = stats.total_messages_posted + 1;
        stats.last_activity = current_time;

        // Emit event
        event::emit(MessagePosted {
            sender: sender_addr,
            message: message,
            timestamp: current_time,
        });
    }

    /// Batch post multiple messages
    public entry fun post_messages_batch(
        account: &signer, 
        contract_owner: address, 
        messages: vector<String>
    ) acquires MessageBoard, ContractStats {
        let num_messages = vector::length(&messages);
        let i = 0;
        
        while (i < num_messages) {
            let message = *vector::borrow(&messages, i);
            post_message(account, contract_owner, message);
            i = i + 1;
        };
    }

    //
    // View Functions (read-only, can be called without transactions)
    //

    /// Get the current greeting
    #[view]
    public fun get_greeting(contract_owner: address): String acquires GreetingHolder {
        assert!(exists<GreetingHolder>(contract_owner), E_NOT_INITIALIZED);
        borrow_global<GreetingHolder>(contract_owner).greeting
    }

    /// Get greeting with metadata
    #[view]
    public fun get_greeting_info(contract_owner: address): (String, u64, u64) acquires GreetingHolder {
        assert!(exists<GreetingHolder>(contract_owner), E_NOT_INITIALIZED);
        let holder = borrow_global<GreetingHolder>(contract_owner);
        (holder.greeting, holder.created_at, holder.update_count)
    }

    /// Get total number of messages
    #[view]
    public fun get_message_count(contract_owner: address): u64 acquires MessageBoard {
        if (!exists<MessageBoard>(contract_owner)) {
            return 0
        };
        borrow_global<MessageBoard>(contract_owner).total_messages
    }

    /// Get a specific message by index
    #[view]
    public fun get_message(contract_owner: address, index: u64): (address, String, u64) acquires MessageBoard {
        assert!(exists<MessageBoard>(contract_owner), E_NOT_INITIALIZED);
        let message_board = borrow_global<MessageBoard>(contract_owner);
        assert!(index < vector::length(&message_board.messages), E_MESSAGE_NOT_FOUND);
        
        let message = vector::borrow(&message_board.messages, index);
        (message.sender, message.content, message.timestamp)
    }

    /// Get all messages (limited to last 50 for performance)
    #[view]
    public fun get_recent_messages(contract_owner: address): vector<UserMessage> acquires MessageBoard {
        if (!exists<MessageBoard>(contract_owner)) {
            return vector::empty()
        };
        
        let message_board = borrow_global<MessageBoard>(contract_owner);
        let all_messages = &message_board.messages;
        let total_msgs = vector::length(all_messages);
        
        if (total_msgs <= 50) {
            *all_messages
        } else {
            // Return last 50 messages
            let recent_messages = vector::empty();
            let start_index = total_msgs - 50;
            let i = start_index;
            
            while (i < total_msgs) {
                vector::push_back(&mut recent_messages, *vector::borrow(all_messages, i));
                i = i + 1;
            };
            
            recent_messages
        }
    }

    /// Get contract statistics
    #[view]
    public fun get_contract_stats(contract_owner: address): (u64, u64, u64, u64) acquires ContractStats {
        if (!exists<ContractStats>(contract_owner)) {
            return (0, 0, 0, 0)
        };
        
        let stats = borrow_global<ContractStats>(contract_owner);
        (
            stats.total_greetings_updated,
            stats.total_messages_posted,
            stats.unique_users,
            stats.last_activity
        )
    }

    /// Check if contract is initialized
    #[view]
    public fun is_initialized(contract_owner: address): bool {
        exists<GreetingHolder>(contract_owner) && 
        exists<MessageBoard>(contract_owner) && 
        exists<ContractStats>(contract_owner)
    }

    /// Get a personalized greeting for a user
    #[view]
    public fun get_personalized_greeting(contract_owner: address, user_addr: address): String acquires GreetingHolder {
        if (!exists<GreetingHolder>(contract_owner)) {
            return string::utf8(b"Contract not initialized")
        };
        
        let _base_greeting = borrow_global<GreetingHolder>(contract_owner).greeting;
        
        // Simple personalization based on address
        if (user_addr == contract_owner) {
            string::utf8(b"Hello, Contract Owner! ") 
        } else {
            string::utf8(b"Hello, User! ")
        }
    }

    //
    // Helper view functions for more complex queries
    //

    /// Get messages from a specific sender
    #[view]
    public fun get_messages_from_sender(contract_owner: address, sender: address): vector<String> acquires MessageBoard {
        if (!exists<MessageBoard>(contract_owner)) {
            return vector::empty()
        };
        
        let message_board = borrow_global<MessageBoard>(contract_owner);
        let all_messages = &message_board.messages;
        let sender_messages = vector::empty();
        let i = 0;
        let total_msgs = vector::length(all_messages);
        
        while (i < total_msgs) {
            let message = vector::borrow(all_messages, i);
            if (message.sender == sender) {
                vector::push_back(&mut sender_messages, message.content);
            };
            i = i + 1;
        };
        
        sender_messages
    }

    /// Get summary info for dashboard
    #[view]
    public fun get_summary(contract_owner: address): (String, u64, u64, bool) acquires GreetingHolder, MessageBoard, ContractStats {
        if (!is_initialized(contract_owner)) {
            return (string::utf8(b"Not initialized"), 0, 0, false)
        };
        
        let greeting = get_greeting(contract_owner);
        let message_count = get_message_count(contract_owner);
        let (_, _total_messages, _, last_activity) = get_contract_stats(contract_owner);
        
        (greeting, message_count, last_activity, true)
    }
}