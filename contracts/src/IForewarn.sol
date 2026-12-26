// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

interface IForewarn {
    enum Verdict {
        Unscanned,
        NoCode, // an ordinary account, or nothing at all
        TooShort, // under 100 bytes and not a proxy we can follow
        Clear,
        Suspicious
    }

    struct Report {
        Verdict verdict;
        int64 score; // log-odds times 2^32; higher is worse
        address judged; // the code that was read, after following proxies
    }

    /// @notice Judge a contract. Free when called from outside a transaction.
    function scan(address target) external view returns (Report memory);

    /// @notice Judge a contract and remember the verdict for every contract with the same code.
    function scanAndRemember(address target) external returns (Report memory);

    /// @notice Score runtime bytecode that is not deployed on this chain.
    function scoreOf(bytes calldata code) external view returns (int64 score, int64 threshold);
}
