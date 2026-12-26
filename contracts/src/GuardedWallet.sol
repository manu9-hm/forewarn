// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IForewarn} from "./IForewarn.sol";

/// @title GuardedWallet
/// @notice A single-owner wallet that asks Forewarn before it hands out an allowance or sends ETH
///         to a contract. The owner can overrule it, but only after waiting a day: phishing depends
///         on urgency.
contract GuardedWallet {
    uint256 public constant TRUST_DELAY = 1 days;

    address public immutable owner;
    IForewarn public immutable forewarn;

    struct Trust {
        bytes32 codeHash; // trust ends if the code at the address changes
        uint64 from;
    }

    mapping(address => Trust) public trust;

    event Executed(address indexed target, uint256 value, bytes4 selector);
    event TrustRequested(address indexed account, uint256 from);
    event TrustRemoved(address indexed account);

    error NotOwner();
    error MalformedCall();
    error Blocked(address account, IForewarn.Verdict verdict, int64 score);

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    constructor(address owner_, IForewarn forewarn_) {
        owner = owner_;
        forewarn = forewarn_;
    }

    receive() external payable {}

    function execute(
        address target,
        uint256 value,
        bytes calldata data
    ) external onlyOwner returns (bytes memory) {
        address spender = spenderIn(data);
        // A spender must be a contract that reads as clear. An allowance for a plain account or for
        // unreadable code is how most wallet drainers work, so those are refused as well.
        if (spender != address(0)) _check(spender, false);
        // Paying a person is normal. Paying a contract is checked.
        if (value > 0) _check(target, true);

        (bool ok, bytes memory result) = target.call{value: value}(data);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(result, 32), mload(result))
            }
        }
        emit Executed(target, value, bytes4(data));
        return result;
    }

    /// @notice Start the one-day wait after which `account` is no longer checked.
    function requestTrust(address account) external onlyOwner {
        uint64 from = uint64(block.timestamp + TRUST_DELAY);
        trust[account] = Trust(account.codehash, from);
        emit TrustRequested(account, from);
    }

    function removeTrust(address account) external onlyOwner {
        delete trust[account];
        emit TrustRemoved(account);
    }

    function isTrusted(address account) public view returns (bool) {
        Trust memory t = trust[account];
        return t.from != 0 && block.timestamp >= t.from && t.codeHash == account.codehash;
    }

    /// @notice The account that a call would give an allowance to, or zero if it gives none.
    /// @dev Setting an allowance to zero returns zero, so revoking always works.
    function spenderIn(bytes calldata data) public pure returns (address spender) {
        if (data.length < 4) return address(0);
        bytes4 selector = bytes4(data);
        uint256 amount;
        if (
            selector == 0x095ea7b3 || // approve(address,uint256)
            selector == 0x39509351 || // increaseAllowance(address,uint256)
            selector == 0xa22cb465 // setApprovalForAll(address,bool)
        ) {
            if (data.length < 68) revert MalformedCall();
            spender = address(uint160(uint256(bytes32(data[4:36]))));
            amount = uint256(bytes32(data[36:68]));
        } else if (selector == 0x87517c45) {
            // Permit2: approve(address token, address spender, uint160 amount, uint48 expiration)
            if (data.length < 132) revert MalformedCall();
            spender = address(uint160(uint256(bytes32(data[36:68]))));
            amount = uint256(bytes32(data[68:100]));
        }
        if (amount == 0) return address(0);
    }

    function _check(address account, bool allowPlainAccount) private {
        if (isTrusted(account)) return;
        IForewarn.Report memory report = forewarn.scanAndRemember(account);
        if (report.verdict == IForewarn.Verdict.Clear) return;
        if (allowPlainAccount && report.verdict == IForewarn.Verdict.NoCode) return;
        revert Blocked(account, report.verdict, report.score);
    }
}

/// @notice Gives each account one guarded wallet, so the web app can find it again.
contract GuardedWalletFactory {
    IForewarn public immutable forewarn;
    mapping(address owner => GuardedWallet) public walletOf;

    event Created(address indexed owner, GuardedWallet wallet);

    error AlreadyCreated();

    constructor(IForewarn forewarn_) {
        forewarn = forewarn_;
    }

    function create() external returns (GuardedWallet wallet) {
        if (address(walletOf[msg.sender]) != address(0)) revert AlreadyCreated();
        wallet = new GuardedWallet(msg.sender, forewarn);
        walletOf[msg.sender] = wallet;
        emit Created(msg.sender, wallet);
    }
}
