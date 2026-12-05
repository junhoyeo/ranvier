// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;
import {EscapeAccounting} from "../src/EscapeAccounting.sol";
interface Vm { function roll(uint256) external; function expectRevert(bytes4) external; }
/// Test-only: all inputs are unauthenticated. Never use as a vault.
contract UnsafeHarness is EscapeAccounting {
    function accept() external { _acceptedHead(); }
    function freeze() external { _freeze(bytes32(uint256(12)), 5, 2, 4, 30, 100, 20, 10); }
    function escape(bytes32 a, uint64 n) external { _recordEscape(a, bytes32(uint256(1)), n, ""); }
    bool public strict;
    bytes32 public expectedAccount;
    bytes32 public expectedRecipient;
    uint64 public expectedAmount;
    bytes32 public expectedProofHash;
    function expectClaim(bytes32 a, bytes32 recipient, uint64 n, bytes calldata proof) external {
        strict = true; expectedAccount = a; expectedRecipient = recipient;
        expectedAmount = n; expectedProofHash = keccak256(proof);
    }
    function claim(bytes32 a, bytes32 recipient, uint64 n, bytes calldata proof) external {
        _recordEscape(a, recipient, n, proof);
    }
    function _authorizeEscape(bytes32 a, bytes32 recipient, uint64 n, bytes memory proof) internal view override {
        if (strict) {
            if (a != expectedAccount || recipient != expectedRecipient || n != expectedAmount
                || keccak256(proof) != expectedProofHash) revert Invalid();
        } else if (proof.length != 0) revert Invalid();
    }
    function rejectedEscape(bytes32 a, uint64 n) external { _recordEscape(a, bytes32(uint256(1)), n, hex"01"); }
    function refund(uint64 i, uint64 n) external { _recordUnconsumedRefund(i, n); }
    function outbox(uint64 h, uint64 i, bytes32 intent, uint8 k, uint64 n) external { _recordOutbox(h, i, intent, k, n); }
    function prepay(uint64 h, uint64 i, bytes32 intent) external { _recordPreFreezeOutbox(h, i, intent); }
    function required() external view returns (uint256) { return _requiredPrincipal(); }
}
contract EscapeAccountingTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    UnsafeHarness h;
    function setUp() public { h = new UnsafeHarness(); }
    function ready() internal { vm.roll(block.number + 21600); h.freeze(); }
    function testFreezeAndHeartbeat() public {
        vm.roll(block.number + 21599); vm.expectRevert(EscapeAccounting.TooEarly.selector); h.freeze();
        h.accept(); vm.roll(block.number + 1);
        vm.expectRevert(EscapeAccounting.TooEarly.selector); h.freeze();
        vm.roll(block.number + 21599); h.freeze();
        require(h.frozen() && h.frozenVersion() == 5 && h.frozenConsumedCount() == 2);
        vm.expectRevert(EscapeAccounting.Frozen.selector); h.accept();
        vm.expectRevert(EscapeAccounting.Frozen.selector); h.freeze();
        vm.expectRevert(EscapeAccounting.Frozen.selector); h.prepay(1, 0, bytes32(uint256(1)));
    }
    function testReplayAndDisjointReserve() public {
        h.prepay(1, 0, bytes32(uint256(1))); ready(); require(h.required() == 160);
        h.escape(bytes32(uint256(7)), 60); require(h.required() == 100);
        vm.expectRevert(EscapeAccounting.Invalid.selector); h.escape(bytes32(uint256(7)), 1);
        vm.expectRevert(EscapeAccounting.Invalid.selector); h.escape(bytes32(uint256(8)), 41);
        vm.expectRevert(EscapeAccounting.Invalid.selector); h.refund(1, 1);
        vm.expectRevert(EscapeAccounting.Invalid.selector); h.refund(4, 1);
        h.refund(2, 20); vm.expectRevert(EscapeAccounting.Invalid.selector); h.refund(2, 1);
        vm.expectRevert(EscapeAccounting.Invalid.selector); h.outbox(1, 0, bytes32(uint256(2)), 0, 1);
        vm.expectRevert(EscapeAccounting.Invalid.selector); h.outbox(2, 0, bytes32(uint256(1)), 0, 1);
        h.outbox(2, 0, bytes32(uint256(2)), 0, 20);
        vm.expectRevert(EscapeAccounting.Invalid.selector); h.outbox(3, 0, bytes32(uint256(3)), 0, 1);
        h.outbox(3, 0, bytes32(uint256(3)), 1, 10);
        require(h.required() == 50);
        h.escape(bytes32(uint256(8)), 40); h.refund(3, 10); require(h.required() == 0);
    }
    function testRejectedProofLeavesAccountAndSupplyUnchanged() public {
        ready();
        bytes32 account = bytes32(uint256(9));
        vm.expectRevert(EscapeAccounting.Invalid.selector); h.rejectedEscape(account, 5);
        require(!h.escapedAccount(account) && h.remainingSupply() == 100 && h.required() == 160);
        h.escape(account, 5);
        require(h.escapedAccount(account) && h.remainingSupply() == 95);
    }
    function testAuthorizationBindsAllFields() public {
        ready();
        bytes32 account = bytes32(uint256(9));
        h.expectClaim(account, bytes32(uint256(0x1234)), 5, hex"abcd");
        vm.expectRevert(EscapeAccounting.Invalid.selector); h.claim(bytes32(uint256(8)), bytes32(uint256(0x1234)), 5, hex"abcd");
        vm.expectRevert(EscapeAccounting.Invalid.selector); h.claim(account, bytes32(uint256(0x1235)), 5, hex"abcd");
        vm.expectRevert(EscapeAccounting.Invalid.selector);
        h.claim(account, bytes32((uint256(1) << 200) | uint256(0x1234)), 5, hex"abcd");
        vm.expectRevert(EscapeAccounting.Invalid.selector); h.claim(account, bytes32(uint256(0x1234)), 6, hex"abcd");
        vm.expectRevert(EscapeAccounting.Invalid.selector); h.claim(account, bytes32(uint256(0x1234)), 5, hex"abce");
        require(!h.escapedAccount(account) && !h.escapedAccount(bytes32(uint256(8))));
        require(h.remainingSupply() == 100 && h.required() == 160);
        h.claim(account, bytes32(uint256(0x1234)), 5, hex"abcd");
        require(h.escapedAccount(account) && h.remainingSupply() == 95 && h.required() == 155);
    }
    function testNotFrozen() public {
        vm.expectRevert(EscapeAccounting.NotFrozen.selector); h.escape(bytes32(uint256(1)), 1);
        vm.expectRevert(EscapeAccounting.NotFrozen.selector); h.refund(2, 1);
    }
}
