// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;
import {AbstractTaoClaims} from "./AbstractTaoClaims.sol";

contract NoHeadSettlement {
    function acceptedHead() external pure returns (bytes32) {
        return bytes32(0);
    }
}

/// Test-only harness. Its only settlement has a permanently empty head.
contract ClaimHarness is AbstractTaoClaims {
    constructor(address settlement)
        AbstractTaoClaims(
            settlement,
            settlement.codehash,
            address(1),
            bytes32(uint256(1)),
            hex"888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb"
        )
    {}

    bool public coveragePassed;

    function claim(bytes memory leaf, bytes32[] memory siblings) external {
        _claim(leaf, siblings);
    }

    function probeCoverage(uint256 principal, uint256 paid, uint256 actual) external {
        _requireCoverage(principal, paid, actual);
        coveragePassed = true;
    }
}

interface VmClaims {
    function deal(address account, uint256 balance) external;
}

contract AbstractTaoClaimsTest {
    VmClaims constant VM = VmClaims(address(uint160(uint256(keccak256("hevm cheat code")))));

    function testDeficitRejectsWithoutStateChange() public {
        NoHeadSettlement settlement = new NoHeadSettlement();
        ClaimHarness vault = new ClaimHarness(address(settlement));
        VM.deal(address(vault), 1 ether);
        (bool ok, bytes memory data) = address(vault).call(abi.encodeCall(vault.probeCoverage, (1000, 200, 799)));
        require(!ok && bytes4(data) == AbstractTaoClaims.InsufficientBacking.selector);
        require(!vault.coveragePassed() && vault.paidWithdrawals() == 0 && vault.paidRefunds() == 0);
        require(!vault.spentPosition(1, 0) && !vault.spentIntent(bytes32(uint256(7))));
        require(address(vault).balance == 1 ether);
        (ok,) = address(vault).call(abi.encodeCall(vault.probeCoverage, (1000, 1001, type(uint256).max)));
        require(!ok && !vault.coveragePassed());
    }

    function testNoAcceptedHeadNeverMarksCandidate() public {
        NoHeadSettlement settlement = new NoHeadSettlement();
        ClaimHarness vault = new ClaimHarness(address(settlement));
        VM.deal(address(vault), 1 ether);
        bytes32 intent = hex"7c226e9fd31b7818f7aec69e97123a3f3b25b1e9029488c9ac8424ed8138290c";
        // Epoch, height and index are provisional: no canonical leaf has been issued.
        bytes memory leaf = abi.encodePacked(
            "ranvier/tao-obligation/leaf/v1",
            bytes1(0),
            hex"888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb",
            uint64(0),
            uint64(1),
            uint64(0),
            intent,
            uint8(0),
            uint64(40000),
            bytes32(uint256(0x0101010101010101010101010101010101010101010101010101010101010101))
        );
        (bool ok, bytes memory data) = address(vault).call(abi.encodeCall(vault.claim, (leaf, new bytes32[](0))));
        require(!ok && bytes4(data) == AbstractTaoClaims.NoAcceptedHead.selector);
        require(!vault.spentPosition(1, 0) && !vault.spentIntent(intent));
        require(vault.paidWithdrawals() == 0 && vault.paidRefunds() == 0);
        require(address(vault).balance == 1 ether);
    }
}
