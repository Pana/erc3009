// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import "./ERC3009.sol";

/*
  Example ERC20 token that supports ERC-3009. Name and symbol are provided
  and initial supply minted to deployer for testing/demo.
*/
contract ERC3009Token is ERC20, ERC3009 {
    uint8 _decimals;
    
    constructor(
        string memory name_,
        string memory symbol_,
        uint8 decimals_,
        uint256 initialSupply
    ) ERC20(name_, symbol_) ERC3009(name_) {
        _decimals = decimals_;
        if (initialSupply > 0) {
            _mint(msg.sender, initialSupply);
        }
    }

    function decimals() public view override returns (uint8) {
        return _decimals;
    }
}