// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {SP1Verifier} from "../upstream/src/v6.1.0/SP1VerifierGroth16.sol";
import {AutopilotReceipts} from "../src/AutopilotReceipts.sol";
import {AutopilotNativeReceipts} from "../src/AutopilotNativeReceipts.sol";
import {AutopilotMarket} from "../src/AutopilotMarket.sol";

interface VmPolicyProof {
    function readFileBinary(string calldata path) external view returns (bytes memory);
    function expectRevert() external;
    function expectRevert(bytes4 selector) external;
    function warp(uint256 timestamp) external;
    function chainId(uint256) external;
}

/// The exact SP1 policy proof exported by the lab, not a substitute verifier.
contract AutopilotGroth16Test {
    VmPolicyProof constant vm = VmPolicyProof(address(uint160(uint256(keccak256("hevm cheat code")))));
    bytes32 constant VK = 0x00d4ec2fc1f2f6ced747e63944892dbc782cd62a8dea6e9e0f3c4062c27cf31d;
    bytes32 constant DIGEST = 0x3199e592a96c0fb5eac07bb89da96031419bf13ab3616f6297fabd8dab5e60e8;

    function testPrivateReceiptRequiresCorrectProofKindAndPreventsReplay() public {
        // Use the stock verifier under Forge. The native node uses the corresponding spec-498 build.
        address verifier = address(new SP1Verifier());
        vm.expectRevert(AutopilotNativeReceipts.InvalidReceipt.selector);
        new AutopilotNativeReceipts(verifier);
        vm.chainId(42);
        AutopilotNativeReceipts board = new AutopilotNativeReceipts(verifier);
        bytes memory values = vm.readFileBinary("./test/vectors/autopilot/public-values.bin");
        bytes memory proof = vm.readFileBinary("./test/vectors/autopilot/solidity-proof.bin");
        bytes32 other = board.EXECUTION();
        vm.expectRevert(AutopilotNativeReceipts.InvalidReceipt.selector);
        board.record(other, values, proof);
        values[151] ^= bytes1(uint8(1));
        vm.expectRevert();
        board.record(VK, values, proof);
        values[151] ^= bytes1(uint8(1));
        board.record(VK, values, proof);
        require(board.statements(DIGEST) == sha256(values), "wrong digest");
        vm.expectRevert(AutopilotNativeReceipts.InvalidReceipt.selector);
        board.record(VK, values, proof);
    }

    function testRealPolicyProofThroughSettlementAndMutationControls() public {
        // Receipt is delivered after expiry; the proven execution preceded it.
        vm.warp(1797588407);
        bytes memory values = vm.readFileBinary("./test/vectors/autopilot/public-values.bin");
        bytes memory proof = vm.readFileBinary("./test/vectors/autopilot/solidity-proof.bin");
        require(values.length == 152 && proof.length == 356, "bad receipt lengths");
        AutopilotReceipts registry = new AutopilotReceipts(address(new SP1Verifier()), VK);
        AutopilotMarket market = new AutopilotMarket(address(registry), bytes32(uint256(1)), 20_000_000_000, 6_000_000);
        market.openEpoch(1, 1000, 100, 50, 1797588406);
        values[151] ^= bytes1(uint8(1));
        vm.expectRevert();
        registry.record(values, proof);
        values[151] ^= bytes1(uint8(1));
        proof[355] ^= bytes1(uint8(1));
        vm.expectRevert();
        registry.record(values, proof);
        proof[355] ^= bytes1(uint8(1));
        registry.record(values, proof);
        require(registry.commitments(DIGEST) == sha256(values), "wrong evidence");
        market.settle(values);
        require(market.usdc() == 19_900_000_000 && market.btc() == 6_124_937 && market.settled(DIGEST), "incorrect fill");
        vm.expectRevert(AutopilotMarket.AlreadySettled.selector);
        market.settle(values);
        vm.expectRevert(AutopilotReceipts.AlreadyRecorded.selector);
        registry.record(values, proof);
    }
}
