# Forewarn: technical report

## 1. The problem

A token approval lets another contract spend your tokens. Phishing sites ask for one under a false pretext and then take everything. A blocklist only helps after somebody has reported the address, which often means after a theft.

The bytecode, however, is public from the moment the contract is deployed. Forewarn asks two questions:

1. How much does bytecode alone reveal about a phishing contract nobody has reported yet?
2. Can the check run on chain, so that a wallet can enforce it without trusting a server?

## 2. Data

The labels come from PhishingHook (De Rosa et al., IEEE DSN 2025): 7,000 Ethereum contracts deployed from October 2023 to October 2024, about half of them flagged as phishing on Etherscan.

Three problems had to be fixed before the data could give an honest result.

| Problem | Size | What I did |
| --- | --- | --- |
| Stubs under 100 bytes, nearly all minimal proxies with no logic of their own | 1,423 contracts | Dropped. On chain, the proxy is followed to its target instead |
| Clones: the same opcodes, with only constants changed | 5,577 contracts, 2,857 distinct programs | Kept one of each, dated by its first appearance |
| Programs labelled both phishing and legitimate | 62 programs | Dropped |

That leaves 2,795 programs, split by date:

| Part | First seen | Programs | Phishing |
| --- | --- | --- | --- |
| Train | up to 18 May 2024 | 1,815 | 907 |
| Validation | 19 May to 17 July 2024 | 535 | 230 |
| Test | from 18 July 2024 | 445 | 169 |

**This matters more than the choice of model.** With an ordinary random split, 66% of test contracts have code that is also in the training part. The same random forest gets 93.7% accuracy on that split, and 83.6% on later, unseen programs.

## 3. Model

**Inputs.** The code is cut into opcodes, skipping the data inside `PUSH` instructions and the metadata that the compiler appends. Each pair of neighbouring opcodes is hashed into one of 1,024 buckets. An input is the square root of a bucket's share of all pairs. The square root keeps a few very common pairs from drowning out rare ones.

On validation data, pairs beat single opcodes for every model I tried (for the network, an AUC of 0.946 against 0.930 in the first comparison).

**Network.** 1,024 inputs, 16 hidden units with ReLU, one output, trained with AdamW and dropout. During training, half of the contracts in each epoch get random legitimate code appended, to make that trick less useful to scammers. In the validation runs this cut the share of padded phishing contracts that escaped from 51% to 38%.

**Threshold.** The lowest score that flags at most 5% of legitimate validation contracts. The test set played no part in choosing it. I did see test scores for the early comparison of feature types; all choices were made on validation numbers.

**Integers.** Each hidden unit gets its own scale, chosen so that its largest weight becomes 127. Because `relu(s·a) = s·relu(a)`, the scale moves into the output weight and costs nothing. Rounding changes the test AUC by 0.0002 and 2 of 445 verdicts.

## 4. On chain

**Storage.** The 16,528 model bytes are the code of a separate contract. Reading code is far cheaper than reading storage: storage would need 517 slots at 2,100 gas each, over a million gas.

**Arithmetic.** The EVM has only 256-bit integers, so one multiplication per weight wastes most of the word. The contract spreads a bucket's 16 weights over two words with eight 32-bit lanes each and multiplies a whole word by the input. The lanes cannot spill into each other:

- The squared inputs add up to at most 2²⁴.
- So 1,024 inputs add up to at most √1024 · 2¹² = 2¹⁷ (Cauchy–Schwarz).
- A stored weight is at most 255, so a lane stays below 2²⁵, well inside 32 bits.

The training code also refuses to export a model whose score could overflow 64 bits.

**Cost.**

| Contract size | First scan | Once remembered |
| --- | --- | --- |
| 173 bytes | 225,325 gas | 27,499 gas |
| 1,279 bytes | 496,774 gas | 27,499 gas |
| 3,556 bytes | 655,058 gas | 27,499 gas |
| 8,124 bytes | 1,359,618 gas | 27,499 gas |
| 24,571 bytes (the maximum is 24,576) | 2,277,299 gas | 27,499 gas |

Verdicts are remembered by code hash, so the first person to scan a program pays and everyone who meets a clone benefits. Deployment costs 4,467,253 gas.

**Same answer everywhere.** Python, Solidity and TypeScript must agree exactly, or the page could say one thing and the wallet do another. Tests compare all three on 40 mainnet contracts from 123 bytes to 24 KB. I also ran Python against Solidity once on all 980 validation and test programs, and every score was identical.

## 5. The wallet

`GuardedWallet` looks inside each call for an allowance (`approve`, `increaseAllowance`, `setApprovalForAll`, Permit2 `approve`) and scans the spender. Some decisions behind it:

- **Plain accounts are refused as spenders.** Honest apps use a contract; a drainer often uses an ordinary account.
- **Revoking always works.** Setting an allowance to zero is never checked.
- **The owner has the last word, a day later.** The model does make mistakes, so there must be a way round it, but not one that a scammer can rush someone through.
- **Trust belongs to the code, not the address.** If the code at a trusted address changes, the trust ends.

## 6. Results

On the 445 test programs:

| | Forewarn | Random forest |
| --- | --- | --- |
| AUC | 0.910 | 0.925 |
| Phishing caught | 54% | 53% |
| Legitimate flagged | 2.5% | 1.1% |
| Precision | 93% | 97% |

The 95% bootstrap interval for the network's AUC is 0.882 to 0.937. Five training seeds gave 0.905 to 0.916. A random forest is slightly better, but 400 trees would not fit in a contract.

**Does it only recognise near-copies?** Partly. Grouping test programs by how similar they are to the closest training program:

| Similarity to training | Programs | AUC | Phishing caught |
| --- | --- | --- | --- |
| 0.95 or more | 229 | 0.935 | 66% |
| 0.85 to 0.95 | 187 | 0.925 | 33% |
| under 0.85 | 29 | 0.818 | 0 of 7 |

The ranking stays useful for moderately new code, but the fixed threshold becomes too strict. For truly new designs the network gives no warning.

**Can a scammer hide?** Yes. Appending legitimate code that never runs:

| Added code, compared with the original | Phishing caught |
| --- | --- |
| none | 54% |
| half as much | 49% |
| the same amount | 37% |
| up to twice as much | 32% |

Someone with the weights could do better than random padding, and the weights are public.

## 7. What I would do next

1. **Count only reachable code.** Padding works because dead code is counted. Following jumps on chain costs gas, but would close the easiest way out.
2. **Retrain on a schedule.** The gap to unseen designs is mostly missing data. A new model means a new contract, so wallets would need a way to choose one.
3. **Look past upgradeable proxies.** A contract cannot read another's storage, but a caller could supply a storage proof.
4. **Measure on a realistic mix.** Half of this dataset is phishing. In the wild it is a small share, so the precision would be lower than 93%.
