# 🛡️ Blockchain-based Anti-Fraud System

Welcome to a decentralized shield against phishing scams in the Web3 world! This project builds an anti-fraud system on the Stacks blockchain using Clarity smart contracts. It allows users to report suspicious wallets, vote on reports, flag malicious addresses, and integrate community-driven intelligence to protect against common scams like fake airdrops, rug pulls, and phishing sites that drain wallets.

By leveraging blockchain's immutability, the system creates a transparent, tamper-proof registry of flagged wallets, helping users and dApps query for risks in real-time. This solves the real-world problem of rampant crypto scams, where billions are lost annually, by crowdsourcing fraud detection without relying on centralized authorities.

## ✨ Features

🔍 Report suspicious wallets with evidence (e.g., transaction hashes or URLs)
🗳️ Community voting to validate reports
🚩 Automatic flagging of wallets meeting threshold criteria
🏆 Reward system for accurate reporters using native tokens
📊 Queryable blacklist for integration with wallets and dApps
🔗 Oracle integration for off-chain scam data verification
👥 Governance for community parameter adjustments
📈 Analytics dashboard for scam trends
🛡️ Multi-level fraud detection (e.g., pattern matching for phishing behaviors)

## 🛠 How It Works

The system is modular, composed of 8 interconnected Clarity smart contracts for scalability and security. Users interact via a frontend dApp, but all logic is on-chain for trustlessness.

**For Reporters**
- Register as a user in the User Registry contract.
- Submit a report to the Report Submission contract with details like wallet address, scam type (e.g., phishing), and evidence.
- If validated preliminarily, it enters the Voting contract for community review.

**For Voters**
- Stake tokens via the Token Staking contract to participate in voting.
- Vote on reports in the Voting contract—upvote if suspicious, downvote if false.
- Reach a consensus threshold to trigger the Flagging contract.

**For Users and dApps**
- Query the Blacklist Registry contract to check if a wallet is flagged.
- Use the Analytics contract to view stats like top reported scams or flagged wallet histories.
- Oracles in the Oracle Integration contract fetch external data (e.g., from scam databases) to auto-flag high-confidence cases.

**Incentives and Governance**
- Accurate reporters earn rewards from the Reward Distribution contract.
- Community members propose changes via the Governance contract, like adjusting vote thresholds or reward rates.

This design ensures decentralization: no single entity controls flagging, reducing false positives through voting, and rewarding participation to encourage a vigilant community.

## 📂 Smart Contracts Overview

1. **User Registry**: Manages user registrations and reputations to prevent sybil attacks.
2. **Report Submission**: Handles submission and initial validation of fraud reports.
3. **Voting**: Facilitates community voting on reports with stake-weighted mechanics.
4. **Flagging**: Applies flags to wallets based on vote outcomes or oracle data.
5. **Blacklist Registry**: Maintains an immutable list of flagged wallets and their details.
6. **Oracle Integration**: Interfaces with external oracles for off-chain scam verification.
7. **Token Staking & Rewards**: SIP-10 compliant token for staking, voting, and distributing rewards.
8. **Governance**: Allows token holders to vote on system parameters like thresholds.
9. **Analytics**: Provides read-only functions for querying scam trends and statistics.

## 🚀 Getting Started

- Deploy the contracts on Stacks testnet using Clarinet.
- Integrate with a frontend (e.g., React + Hiro Wallet) for user interactions.
- Test scenarios: Report a fake phishing wallet, vote, and query flags.

Protect the Web3 ecosystem—one flag at a time! 🚫🐟