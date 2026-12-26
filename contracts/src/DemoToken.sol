// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

/// @notice Worthless tokens for trying the wallet. Anyone can mint.
contract DemoToken is ERC20("Forewarn Demo", "DEMO") {
    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}
