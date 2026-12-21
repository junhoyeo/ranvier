// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {SP1Verifier} from "../upstream/src/v6.1.0/SP1VerifierGroth16.sol";
import {AutopilotExecution} from "../src/AutopilotExecution.sol";
import {AutopilotReserve} from "../src/AutopilotReserve.sol";
import {AutopilotTestToken} from "../src/AutopilotTestToken.sol";
import {AutopilotNativeMarket} from "../src/AutopilotNativeMarket.sol";
import {AutopilotNativeReceipts} from "../src/AutopilotNativeReceipts.sol";

interface VmRealExecution {
    function readFileBinary(string calldata path) external view returns (bytes memory);
    function prank(address) external;
    function expectRevert() external;
    function expectRevert(bytes4) external;
    function chainId(uint256) external;
}

/// Reuse the same signed RVAE swap against the two disjoint test ledgers.
abstract contract RealExecutionVector {
    VmRealExecution constant vm = VmRealExecution(address(uint160(uint256(keccak256("hevm cheat code")))));
    bytes32 constant VK = 0x00f8d064e9ea00246f46cb053e8a662eb640c71d23a083f734edd7a74d234ee8;
    address constant OWNER = 0x2A8B7dBC175e18d49fa613Ff66BF9472ABef1793;
    bytes32 constant VAULT = 0x4310993014f06b4615a98a009bb421360b80908b55da7e46ad105c07873bc930;
    bytes32 constant AGENT = 0x51d48054000702d108385d4d6a5d83b724b924fc3c2054a557f20b24e69d8883;
    bytes32 constant PARENT = 0xe50c8439c274638a184faba98544bf9399057597c31588e40d409cbbf28a553f;
    bytes32 constant TX = 0x6dda56580698b3e0b6ca70d685aaca7265259140dac416c806becbf146e82cbc;

    function vector() internal view returns (bytes memory values, bytes memory proof) {
        values = vm.readFileBinary("./test/vectors/autopilot/execution-values.bin");
        proof = vm.readFileBinary("./test/vectors/autopilot/execution-proof.bin");
        require(values.length == 282 && proof.length == 356, "bad lengths");
        require(sha256(values) == 0x224b14818d6eaaceb391262cf347e6747449795c644c16d892df0c01dc50afff, "wrong trade");
    }
}

contract AutopilotFundedProofTest is RealExecutionVector {
    function testRealProofDrivesBothTokenExits() public {
        vm.chainId(31337);
        (bytes memory values, bytes memory proof) = vector();
        AutopilotExecution ledger = new AutopilotExecution(
            address(new SP1Verifier()), VK, VAULT, AGENT, OWNER, 4, PARENT, 20_000_000_000, 6_000_000, 0, 0
        );
        address maker = address(0xF00D);
        AutopilotTestToken usdc = new AutopilotTestToken(OWNER, maker, 6);
        AutopilotTestToken btc = new AutopilotTestToken(OWNER, maker, 8);
        AutopilotReserve reserve = new AutopilotReserve(address(ledger), address(usdc), address(btc), maker, 30_000_000);
        ledger.bindReserve(address(reserve));
        vm.prank(OWNER);
        usdc.approve(address(reserve), 20_000_000_000);
        vm.prank(OWNER);
        btc.approve(address(reserve), 6_000_000);
        vm.prank(OWNER);
        reserve.fundOwner();
        vm.expectRevert(AutopilotExecution.InvalidExecution.selector);
        ledger.settle(values, proof);
        vm.prank(maker);
        btc.approve(address(reserve), 30_000_000);
        vm.prank(maker);
        reserve.fundMaker();
        values[265] ^= bytes1(uint8(1));
        vm.expectRevert();
        ledger.settle(values, proof);
        values[265] ^= bytes1(uint8(1));
        proof[355] ^= bytes1(uint8(1));
        vm.expectRevert();
        ledger.settle(values, proof);
        proof[355] ^= bytes1(uint8(1));
        require(ledger.pendingPreRoot() == PARENT && !ledger.settledTransactions(TX), "failed proof changed state");
        ledger.settle(values, proof);
        require(ledger.settledTransactions(TX) && ledger.spent() == 100_000_000, "missing trade");
        vm.expectRevert(AutopilotExecution.AlreadySettled.selector);
        ledger.settle(values, proof);
        vm.prank(OWNER);
        ledger.freeze();
        vm.prank(OWNER);
        reserve.exitOwner();
        vm.prank(maker);
        reserve.exitMaker();
        require(usdc.balanceOf(OWNER) == 19_900_000_000 && btc.balanceOf(OWNER) == 6_124_937, "owner exit");
        require(usdc.balanceOf(maker) == 100_000_000 && btc.balanceOf(maker) == 29_875_063, "maker exit");
        require(usdc.balanceOf(address(reserve)) == 0 && btc.balanceOf(address(reserve)) == 0, "unclaimed funds");
    }
}

contract AutopilotNativeExecutionProofTest is RealExecutionVector {
    function testRealExecutionProofThroughPrivateRegistry() public {
        vm.chainId(42);
        (bytes memory values, bytes memory proof) = vector();
        AutopilotNativeReceipts board = new AutopilotNativeReceipts(address(new SP1Verifier()));
        AutopilotNativeMarket ledger = new AutopilotNativeMarket(address(board), VAULT, OWNER, AGENT, 2);
        ledger.openEpoch(1, 1000, 100, 50, 1_797_593_321);
        ledger.pinPreRoot(PARENT);
        vm.expectRevert(AutopilotNativeMarket.InvalidReceipt.selector);
        ledger.settleExecution(values);
        board.record(VK, values, proof);
        require(board.statements(TX) == sha256(values), "unbound statement");
        ledger.settleExecution(values);
        require(ledger.settled(TX) && ledger.used() == 100 && ledger.actionNonce() == 1, "missing fill");
        require(ledger.usdc() == 19_900_000_000 && ledger.btc() == 6_124_937, "owner balances");
        require(ledger.makerUsdc() == 100_000_000 && ledger.makerBtc() == 29_875_063, "maker balances");
        vm.expectRevert(AutopilotNativeMarket.AlreadySettled.selector);
        ledger.settleExecution(values);
    }
}
