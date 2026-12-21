// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {AutopilotMandatedExecution} from "../src/AutopilotMandatedExecution.sol";
import {AutopilotExecution} from "../src/AutopilotExecution.sol";

interface VmMandated {
    function prank(address) external;
    function expectRevert(bytes4) external;
    function addr(uint256 privateKey) external returns (address);
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
}

contract MandatedVerifier {
    function verifyProof(bytes32, bytes calldata, bytes calldata proof) external pure {
        require(proof.length == 1, "proof");
    }
}

contract MandatedReserve {
    address public immutable execution;

    constructor(address execution_) {
        execution = execution_;
    }

    function readyForSettlement(uint64, uint64) external pure returns (bool) {
        return true;
    }
}

contract AutopilotMandatedExecutionTest {
    VmMandated constant vm = VmMandated(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant OTHER = address(0xBEEF);
    bytes32 constant KEY = bytes32(uint256(1));
    bytes32 constant VAULT = bytes32(uint256(2));
    bytes32 constant AGENT = bytes32(uint256(3));
    bytes32 constant INSTANCE = bytes32(uint256(4));

    uint256 constant OWNER_KEY = 0xA11CE;

    function owner() internal returns (address) {
        return vm.addr(OWNER_KEY);
    }

    function deploy() internal returns (AutopilotMandatedExecution ledger) {
        ledger = new AutopilotMandatedExecution(address(new MandatedVerifier()), KEY, VAULT, AGENT, owner(), INSTANCE);
    }

    function testConstructorPinsSyntheticProfileAndDigestTerms() public {
        AutopilotMandatedExecution ledger = deploy();
        require(ledger.moveChainId() == 4 && ledger.usdc() == 20_000_000_000 && ledger.btc() == 6_000_000, "profile");
        require(
            ledger.pendingPreRoot() == bytes32(0) && ledger.authorizedEpoch() == 0 && ledger.instance() == INSTANCE,
            "virgin"
        );
        require(ledger.digestFor(1000, 100, 50, 2000, 1) != ledger.digestFor(1000, 101, 50, 2000, 1), "terms bound");
    }

    function testAuthorizationRejectsWrongOperatorAndUnsignedTerms() public {
        AutopilotMandatedExecution ledger = deploy();
        vm.prank(OTHER);
        vm.expectRevert(AutopilotExecution.Unauthorized.selector);
        ledger.authorize(1000, 100, 50, 2000, 1, hex"");
        vm.expectRevert(AutopilotMandatedExecution.InvalidMandate.selector);
        ledger.authorize(1000, 100, 50, 2000, 1, hex"");
        vm.expectRevert(AutopilotMandatedExecution.InvalidMandate.selector);
        ledger.authorize(20_001, 100, 50, 2000, 1, hex"");
        vm.expectRevert(AutopilotMandatedExecution.InvalidMandate.selector);
        ledger.authorize(1000, 101, 50, 2000, 1, hex"");
        vm.expectRevert(AutopilotMandatedExecution.InvalidMandate.selector);
        ledger.authorize(1000, 100, 501, 2000, 1, hex"");
    }

    function testSignedAuthorizationBindsEpochAndEnablesOnlyAuthorizedReceipt() public {
        AutopilotMandatedExecution ledger = deploy();
        bytes32 digest = ledger.digestFor(1000, 100, 50, 2000, 0);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OWNER_KEY, digest);
        ledger.authorize(1000, 100, 50, 2000, 0, abi.encodePacked(r, s, v));
        require(ledger.authorizedEpoch() == 1 && ledger.mandateDigest() == digest, "grant bound");
        MandatedReserve reserve = new MandatedReserve(address(ledger));
        ledger.bindReserve(address(reserve));
        bytes32 preRoot = bytes32(uint256(88));
        ledger.pinPreRoot(preRoot);
        bytes memory values =
            receipt(owner(), preRoot, bytes32(uint256(89)), 1, 0, 100_000_000, 124_937, 124_375, 100_000_000);
        ledger.settle(values, hex"01");
        require(ledger.usdc() == 19_900_000_000 && ledger.btc() == 6_124_937 && ledger.spent() == 100_000_000, "fill");
    }

    function testRejectsChangedSignedTermsAndFrozenAuthorization() public {
        AutopilotMandatedExecution ledger = deploy();
        bytes32 digest = ledger.digestFor(1000, 100, 50, 2000, 0);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OWNER_KEY, digest);
        vm.expectRevert(AutopilotMandatedExecution.InvalidMandate.selector);
        ledger.authorize(1000, 99, 50, 2000, 0, abi.encodePacked(r, s, v));
        vm.prank(owner());
        ledger.freeze();
        vm.expectRevert(AutopilotMandatedExecution.InvalidMandate.selector);
        ledger.authorize(1000, 100, 50, 2000, 0, abi.encodePacked(r, s, v));
    }

    function grant(AutopilotMandatedExecution ledger, uint64 expiry, uint64 nonce) internal {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OWNER_KEY, ledger.digestFor(150, 100, 50, expiry, nonce));
        ledger.authorize(150, 100, 50, expiry, nonce, abi.encodePacked(r, s, v));
    }

    function testSignedGrantGuardsOrderPriceAndTotalSpendAcrossEpochs() public {
        AutopilotMandatedExecution ledger = deploy();
        address customer = owner();
        ledger.bindReserve(address(new MandatedReserve(address(ledger))));
        bytes32 root = bytes32(uint256(8));
        bytes32 post = bytes32(uint256(9));
        grant(ledger, 2000, 0);
        ledger.pinPreRoot(root);
        vm.expectRevert(AutopilotMandatedExecution.InvalidMandate.selector);
        ledger.settle(receipt(customer, root, post, 1, 0, 101_000_000, 126_000, 125_619, 101_000_000), hex"01");
        vm.expectRevert(AutopilotMandatedExecution.InvalidMandate.selector);
        ledger.settle(receipt(customer, root, post, 1, 0, 100_000_000, 124_937, 124_374, 100_000_000), hex"01");
        vm.expectRevert(AutopilotMandatedExecution.InvalidMandate.selector);
        ledger.settle(receipt(customer, root, post, 2, 0, 100_000_000, 124_937, 124_375, 100_000_000), hex"01");
        require(ledger.spent() == 0 && ledger.actionNonce() == 0 && ledger.pendingPreRoot() == root);
        ledger.settle(receipt(customer, root, post, 1, 0, 100_000_000, 124_937, 124_375, 100_000_000), hex"01");
        ledger.pinPreRoot(post);
        bytes memory second = receipt(customer, post, root, 1, 1, 100_000_000, 124_937, 124_375, 200_000_000);
        second[109] = 0xaa;
        vm.expectRevert(AutopilotMandatedExecution.InvalidMandate.selector);
        ledger.settle(second, hex"01");
        require(ledger.spent() == 100_000_000 && ledger.actionNonce() == 1);
        second = receipt(customer, post, root, 1, 1, 50_000_000, 62_468, 62_188, 150_000_000);
        second[109] = 0xbb;
        ledger.settle(second, hex"01");
        grant(ledger, 2000, 2); // The intervening Move revocation consumed nonce 1.
        ledger.pinPreRoot(root);
        bytes memory renewed = receipt(customer, root, post, 3, 0, 100_000_000, 124_937, 124_375, 100_000_000);
        renewed[109] = 0xcc;
        ledger.settle(renewed, hex"01");
        require(ledger.epoch() == 3 && ledger.actionNonce() == 1 && ledger.spent() == 100_000_000);
    }

    function testExpiryEqualityAndReusedOrCrossInstanceGrantsFail() public {
        AutopilotMandatedExecution ledger = deploy();
        address customer = owner();
        AutopilotMandatedExecution other = new AutopilotMandatedExecution(
            address(new MandatedVerifier()), KEY, VAULT, AGENT, customer, bytes32(uint256(5))
        );
        ledger.bindReserve(address(new MandatedReserve(address(ledger))));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OWNER_KEY, ledger.digestFor(150, 100, 50, 1000, 0));
        bytes memory signature = abi.encodePacked(r, s, v);
        vm.expectRevert(AutopilotMandatedExecution.InvalidMandate.selector);
        other.authorize(150, 100, 50, 1000, 0, signature);
        ledger.authorize(150, 100, 50, 1000, 0, signature);
        vm.expectRevert(AutopilotMandatedExecution.InvalidMandate.selector);
        ledger.authorize(150, 100, 50, 1000, 0, signature);
        bytes32 root = bytes32(uint256(88));
        ledger.pinPreRoot(root);
        vm.expectRevert(AutopilotMandatedExecution.InvalidMandate.selector);
        ledger.settle(
            receipt(customer, root, bytes32(uint256(89)), 1, 0, 100_000_000, 124_937, 124_375, 100_000_000), hex"01"
        );
        require(ledger.pendingPreRoot() == root && ledger.spent() == 0);
    }

    function receipt(
        address customer,
        bytes32 preRoot,
        bytes32 postRoot,
        uint64 receiptEpoch,
        uint64 nonce,
        uint64 input,
        uint64 output,
        uint64 minOut,
        uint64 spentAfter
    ) internal pure returns (bytes memory) {
        return abi.encodePacked(
            bytes4(0x52564145),
            uint8(1),
            uint8(4),
            uint64(1),
            preRoot,
            postRoot,
            bytes32(uint256(99)),
            bytes32(uint256(100)),
            VAULT,
            AGENT,
            bytes20(customer),
            uint64(1000),
            receiptEpoch,
            nonce,
            input,
            output,
            minOut,
            spentAfter
        );
    }
}
