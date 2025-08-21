//! Runnable example demonstrating account management capabilities
//! 
//! Run with: cargo run --example account_demo

use examples::account_management_example::run_account_management_example;

fn main() {
    match run_account_management_example() {
        Ok(()) => {
            println!("\n🎯 Example completed successfully!");
            std::process::exit(0);
        },
        Err(e) => {
            eprintln!("❌ Example failed: {}", e);
            std::process::exit(1);
        }
    }
}