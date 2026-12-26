# Forewarn

**A neural network that runs inside a smart contract and reads other contracts for signs of phishing.**

[![CI](https://github.com/manu9-hm/forewarn/actions/workflows/ci.yml/badge.svg)](https://github.com/manu9-hm/forewarn/actions/workflows/ci.yml)

Many wallet-draining scams need one thing from you: an approval that lets their contract spend your tokens. Forewarn reads the contract's bytecode first. A wallet can call it in the same transaction and refuse the approval, with no server or oracle to trust.

**Stack:** Python, PyTorch, scikit-learn, Solidity, Hardhat 3, TypeScript, React, ethers, Vite, GitHub Actions.

![A phishing contract from Ethereum, drawn as one cell per opcode. Orange cells pushed the score towards phishing.](docs/scan.png)

## What it does

- **Scores any contract from its bytecode.** Source code is not needed, which matters because scammers can simply not publish it.
- **Runs the network on chain.** 16,417 trained numbers, stored as integers in one contract. A typical first scan costs about 650,000 gas, and any later scan of the same code costs 27,000. Asking from outside a transaction is free.
- **Gives the same answer everywhere.** Python, Solidity and TypeScript return the same 64-bit integer. I compared Python and Solidity on all 980 validation and test contracts: 980 matched.
- **Protects a wallet.** `GuardedWallet` checks the spender before each approval. The owner can overrule it, but only after a day, because phishing depends on urgency.
- **Shows its reasons.** The web app marks which opcode pairs moved the score.

## How good is it?

Tested on 445 contracts that first appeared **after** the training and validation months, with every clone of an earlier contract removed:

| | Forewarn, on chain | Random forest, 400 trees, off chain |
| --- | --- | --- |
| AUC | 0.910 (95% interval 0.882 to 0.937) | 0.925 |
| Phishing contracts caught | 54% | 53% |
| Legitimate contracts flagged | 2.5% | 1.1% |
| Warnings that are right | 93% | 97% |

So a warning means a lot, and silence means little: **it misses almost half of new phishing contracts.**

### Why not 94%?

Because that number would be misleading. The [dataset](https://github.com/quapsale/phishinghook) has 7,000 labelled contracts, but many are copies of each other. With a random split, 66% of the test contracts have code that was already in the training part. The same random forest scores 93.7% accuracy that way, and 83.6% on later contracts it has not seen.

[The report](docs/report.md) covers how it was built, what it misses, and how a scammer could get around it.

## Try it

Needs Node 22 or newer. The trained model is in the repository.

```bash
git clone https://github.com/manu9-hm/forewarn && cd forewarn

# 1. A local chain (leave it running)
cd contracts && npm ci && npx hardhat node

# 2. In a second terminal, from the forewarn folder: deploy, then start the web app
cd contracts && npm run deploy:local
cd ../web && npm ci && npm run dev
```

Open the page, choose **Local chain**, and use the local test account. Approving the phishing contract is refused:

![The guarded wallet refusing an approval](docs/wallet.png)

### Tests

```bash
cd contracts && npm test        # 20 tests, on real mainnet bytecode
cd contracts && npm run gas     # what a scan costs
cd web && npm test
pip install -e "ml[dev]" && pytest ml
```

### Train it again

```bash
pip install -e ml
forewarn train       # about 10 seconds on two CPU cores; downloads 40 MB first
forewarn samples     # contracts for the Solidity and web tests
forewarn evaluate    # every number on this page, saved to model/metrics.json
forewarn score 0x6080…
```

### Put it on Sepolia

Use a new account that holds only test ETH.

```bash
cd contracts
export SEPOLIA_RPC_URL=https://ethereum-sepolia-rpc.publicnode.com
export SEPOLIA_PRIVATE_KEY=0x...
npm run deploy:sepolia
```

The script saves the addresses to `web/src/deployments.json`, and the web app then offers the wallet on Sepolia.

## How it works

```mermaid
flowchart LR
    A[Contract address] --> B[Follow proxies]
    B --> C[Read bytecode]
    C --> D[Count pairs of<br/>neighbouring opcodes]
    D --> E[1,024 inputs]
    E --> F[16 hidden units]
    F --> G{Score above<br/>threshold?}
    G -- yes --> H[Refuse the approval]
    G -- no --> I[Let it through]
```

Each opcode pair falls into one of 1,024 buckets. A bucket has 16 one-byte weights. The contract spreads them over two 256-bit words of eight lanes each, so one `MUL` instruction does eight multiplications.

| Folder | What is in it |
| --- | --- |
| `ml/` | Data cleaning, training, rounding to integers, evaluation |
| `contracts/` | `Forewarn.sol` (the network), `GuardedWallet.sol`, tests, deployment |
| `web/` | The scanner and wallet page |
| `model/` | The trained model, its measurements, and test contracts |
| `docs/` | The technical report |

## Limits

- It is a prototype and has not been audited. Do not keep real money in the wallet.
- It has been run on a local chain only so far.
- It cannot see behind upgradeable proxies, because their target is in storage that other contracts cannot read.
- A scammer who knows the model can hide from it. Adding twice as much harmless code cuts the share caught from 54% to 32%.
- The wallet checks approvals and ETH payments. It does not check plain token transfers.

## Credits

Labelled contracts: *PhishingHook: Catching Phishing Ethereum Smart Contracts leveraging EVM Opcodes*, De Rosa et al., IEEE DSN 2025, MIT licence. This project is MIT licensed too.
