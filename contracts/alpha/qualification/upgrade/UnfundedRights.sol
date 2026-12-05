// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

/// Disposable storage-continuity fixture only. No tokens, proof, dispatch or backing.
contract UnfundedRights {
    struct Right {
        address beneficiary;
        uint96 units;
    }

    Right public pending;
    Right public unpaid;
    Right public represented;
    uint256 public immutable deadline;
    bool public frozen;

    error NoAuthenticatedGuard();
    error NotDue();

    constructor(bytes32 localEvmGenesis) {
        require(block.chainid == 42 && block.number > 0 && block.number < 256);
        require(blockhash(0) == localEvmGenesis && localEvmGenesis != bytes32(0));
        pending = Right(address(0xA1), 7);
        unpaid = Right(address(0xB2), 3);
        represented = Right(address(0xA1), 5);
        deadline = block.number + 2;
    }

    function deposit() external pure {
        revert NoAuthenticatedGuard();
    }

    function finalize() external pure {
        revert NoAuthenticatedGuard();
    }

    function claim() external pure {
        revert NoAuthenticatedGuard();
    }

    function freeze() external {
        if (frozen || block.number < deadline) revert NotDue();
        frozen = true;
    }
}
