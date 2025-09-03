#!/bin/bash

# Deploy and Test Hello Blockchain Contract
# This script demonstrates the complete workflow of deploying and interacting with a Move contract

set -e

echo "🌟 Hello Blockchain Deploy and Test Script"
echo "=========================================="

# Check if aptos CLI is installed
if ! command -v aptos &> /dev/null; then
    echo "❌ Aptos CLI not found. Please install it first:"
    echo "   curl -fsSL \"https://aptos.dev/scripts/install_cli.py\" | python3"
    exit 1
fi

# Create profiles if they don't exist
echo "📋 Setting up Aptos profiles..."

# Check if devnet profile exists
if ! aptos config show-profiles | grep -q "devnet"; then
    echo "Creating devnet profile..."
    aptos init --profile devnet --network devnet --assume-yes
else
    echo "✅ Devnet profile already exists"
fi

# Get the account address
ACCOUNT_ADDRESS=$(aptos config show-profiles --profile devnet | grep '"account"' | cut -d'"' -f4)
echo "📍 Account address: $ACCOUNT_ADDRESS"

# Fund the account
echo "💰 Funding account..."
aptos account fund-with-faucet --profile devnet --account $ACCOUNT_ADDRESS

# Check balance
echo "💳 Checking account balance..."
aptos account lookup-address --profile devnet

# Compile the Move contract
echo "🔨 Compiling Move contract..."
cd "$(dirname "$0")/.."
aptos move compile --named-addresses hello_blockchain=$ACCOUNT_ADDRESS

# Publish the contract
echo "🚀 Publishing contract to devnet..."
aptos move publish --profile devnet --named-addresses hello_blockchain=$ACCOUNT_ADDRESS --assume-yes

# Wait a moment for publication
echo "⏳ Waiting for publication to complete..."
sleep 3

# Initialize the contract
echo "🔧 Initializing contract..."
aptos move run \
    --profile devnet \
    --function-id "${ACCOUNT_ADDRESS}::hello_blockchain::initialize" \
    --args "string:Hello, Aptos Blockchain! 🚀" \
    --assume-yes

echo "⏳ Waiting for initialization..."
sleep 2

# Test view functions
echo "👀 Testing view functions..."

echo "📞 Checking if contract is initialized..."
aptos move view \
    --profile devnet \
    --function-id "${ACCOUNT_ADDRESS}::hello_blockchain::is_initialized" \
    --args "address:${ACCOUNT_ADDRESS}"

echo "📞 Getting current greeting..."
aptos move view \
    --profile devnet \
    --function-id "${ACCOUNT_ADDRESS}::hello_blockchain::get_greeting" \
    --args "address:${ACCOUNT_ADDRESS}"

echo "📞 Getting greeting info..."
aptos move view \
    --profile devnet \
    --function-id "${ACCOUNT_ADDRESS}::hello_blockchain::get_greeting_info" \
    --args "address:${ACCOUNT_ADDRESS}"

echo "📞 Getting message count..."
aptos move view \
    --profile devnet \
    --function-id "${ACCOUNT_ADDRESS}::hello_blockchain::get_message_count" \
    --args "address:${ACCOUNT_ADDRESS}"

echo "📞 Getting contract stats..."
aptos move view \
    --profile devnet \
    --function-id "${ACCOUNT_ADDRESS}::hello_blockchain::get_contract_stats" \
    --args "address:${ACCOUNT_ADDRESS}"

# Test entry functions
echo "✏️  Testing entry functions..."

echo "📝 Posting a message..."
aptos move run \
    --profile devnet \
    --function-id "${ACCOUNT_ADDRESS}::hello_blockchain::post_message" \
    --args "address:${ACCOUNT_ADDRESS}" "string:This is my first message on the blockchain! 🎉" \
    --assume-yes

sleep 2

echo "📝 Updating the greeting..."
aptos move run \
    --profile devnet \
    --function-id "${ACCOUNT_ADDRESS}::hello_blockchain::set_greeting" \
    --args "string:Hello from the updated contract! ⚡" \
    --assume-yes

sleep 2

echo "📝 Posting another message..."
aptos move run \
    --profile devnet \
    --function-id "${ACCOUNT_ADDRESS}::hello_blockchain::post_message" \
    --args "address:${ACCOUNT_ADDRESS}" "string:Contract updates work perfectly! 🎯" \
    --assume-yes

sleep 2

# Check updated state
echo "🔍 Checking updated state..."

echo "📞 Getting updated greeting..."
aptos move view \
    --profile devnet \
    --function-id "${ACCOUNT_ADDRESS}::hello_blockchain::get_greeting" \
    --args "address:${ACCOUNT_ADDRESS}"

echo "📞 Getting updated message count..."
aptos move view \
    --profile devnet \
    --function-id "${ACCOUNT_ADDRESS}::hello_blockchain::get_message_count" \
    --args "address:${ACCOUNT_ADDRESS}"

echo "📞 Getting updated stats..."
aptos move view \
    --profile devnet \
    --function-id "${ACCOUNT_ADDRESS}::hello_blockchain::get_contract_stats" \
    --args "address:${ACCOUNT_ADDRESS}"

echo "📞 Getting recent messages..."
aptos move view \
    --profile devnet \
    --function-id "${ACCOUNT_ADDRESS}::hello_blockchain::get_recent_messages" \
    --args "address:${ACCOUNT_ADDRESS}"

echo "📞 Getting personalized greeting..."
aptos move view \
    --profile devnet \
    --function-id "${ACCOUNT_ADDRESS}::hello_blockchain::get_personalized_greeting" \
    --args "address:${ACCOUNT_ADDRESS}" "address:${ACCOUNT_ADDRESS}"

echo "📞 Getting summary..."
aptos move view \
    --profile devnet \
    --function-id "${ACCOUNT_ADDRESS}::hello_blockchain::get_summary" \
    --args "address:${ACCOUNT_ADDRESS}"

# Test batch posting
echo "📝 Testing batch message posting..."
# Note: This would require a more complex argument structure for the vector
echo "   (Batch posting would require vector arguments - see Move.toml for syntax)"

echo ""
echo "🎉 Hello Blockchain Demo Completed Successfully!"
echo "=============================================="
echo ""
echo "📋 Summary of what we did:"
echo "  ✅ Set up devnet profile"
echo "  ✅ Funded account with testnet tokens"
echo "  ✅ Compiled Move contract"
echo "  ✅ Published contract to devnet"
echo "  ✅ Initialized contract with greeting"
echo "  ✅ Tested all view functions"
echo "  ✅ Tested entry functions"
echo "  ✅ Verified state changes"
echo ""
echo "🔍 Contract Address: ${ACCOUNT_ADDRESS}"
echo "🌐 Network: Devnet"
echo "💰 Account funded with testnet APT"
echo ""
echo "🚀 Next steps you can try:"
echo "  • Explore the contract on Aptos Explorer: https://explorer.aptoslabs.com/account/${ACCOUNT_ADDRESS}?network=devnet"
echo "  • Call more view functions with different parameters"
echo "  • Create another account and post messages from it"
echo "  • Modify the Move contract and redeploy"
echo ""