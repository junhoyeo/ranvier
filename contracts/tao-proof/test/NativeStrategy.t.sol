// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {NativeStrategy} from "../src/NativeStrategy.sol";
import {NativeStrategyTestToken} from "../src/NativeStrategyTestToken.sol";
import {SP1Verifier} from "../upstream/src/v6.1.0/SP1VerifierGroth16.sol";

interface VmNativeStrategy {
    function prank(address) external;
    function warp(uint256) external;
    function expectRevert() external;
    function expectRevert(bytes4) external;
}

contract NativeStrategyVerifier {
    bytes32 public immutable key;
    bytes32 public immutable proofHash;

    constructor(bytes32 key_, bytes32 proofHash_) {
        key = key_;
        proofHash = proofHash_;
    }

    function verifyProof(bytes32 key_, bytes calldata, bytes calldata proof) external view {
        require(key_ == key && keccak256(proof) == proofHash, "invalid proof");
    }
}

contract NativeStrategyTest {
    VmNativeStrategy constant vm = VmNativeStrategy(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant MAKER = address(0xA11CE);
    address constant ALICE = address(0xB0B);
    address constant BOB = address(0xCAFE);
    address constant OTHER = address(0xD00D);
    bytes32 constant KEY = bytes32(uint256(7));
    bytes32 constant INSTANCE = bytes32(uint256(8));
    bytes32 constant ROOT0 = bytes32(uint256(9));
    bytes32 constant ROOT1 = bytes32(uint256(10));
    bytes32 constant ROOT2 = bytes32(uint256(11));
    bytes constant PROOF = hex"c0ffee";

    NativeStrategyTestToken usdc;
    NativeStrategyTestToken btc;
    NativeStrategy strategy;

    function setUp() public {
        address[] memory holders = new address[](3);
        holders[0] = MAKER;
        holders[1] = ALICE;
        holders[2] = BOB;
        uint256[] memory dollars = new uint256[](3);
        dollars[0] = 1_000_000_000;
        dollars[1] = 500_000_000;
        dollars[2] = 500_000_000;
        uint256[] memory bitcoin = new uint256[](3);
        bitcoin[0] = 1_000_000;
        bitcoin[1] = 500_000;
        bitcoin[2] = 500_000;
        usdc = new NativeStrategyTestToken("Ranvier Test USD Coin", "tUSDC", 6, holders, dollars);
        btc = new NativeStrategyTestToken("Ranvier Test Bitcoin", "tBTC", 8, holders, bitcoin);
        strategy = new NativeStrategy(
            address(new NativeStrategyVerifier(KEY, keccak256(PROOF))),
            KEY,
            INSTANCE,
            ROOT0,
            100,
            MAKER,
            address(usdc),
            address(btc),
            100,
            _owners()
        );
        _approve(MAKER);
        _approve(ALICE);
        _approve(BOB);
    }

    function testExactDepositsAreOrderedAndProofCreditsOnlyConsumedPrefix() public {
        _deposit(MAKER, 400_000_000, 800_000);
        _deposit(ALICE, 100_000_000, 0);
        require(strategy.depositCount() == 2 && strategy.consumedDepositCount() == 0, "unconsumed");
        bytes32 h1 = bytes32(uint256(101));
        bytes32 h2 = bytes32(uint256(102));
        bytes memory values = _batch(
            ROOT0,
            ROOT1,
            _records(_record(1, MAKER, 1, 400_000_000, 800_000, h1), _record(1, ALICE, 2, 100_000_000, 0, h2))
        );
        strategy.anchor(_order(h1, h2));
        strategy.submit(values, PROOF);
        (uint64 aliceUsdc, uint64 aliceBtc,) = strategy.balances(ALICE);
        require(strategy.consumedDepositCount() == 2 && strategy.makerUsdc() == 400_000_000, "prefix");
        require(strategy.makerBtc() == 800_000 && aliceUsdc == 100_000_000 && aliceBtc == 0, "credits");
        require(strategy.headRoot() == ROOT1 && strategy.headVersion() == 102, "head");
    }

    function testRejectsUnanchoredOutOfOrderOrWrongDepositRecord() public {
        _deposit(MAKER, 400_000_000, 800_000);
        _deposit(ALICE, 100_000_000, 0);
        bytes32 h1 = bytes32(uint256(1));
        bytes32 h2 = bytes32(uint256(2));
        bytes32 goodOne = bytes32(uint256(3));
        bytes32 goodTwo = bytes32(uint256(4));
        bytes memory bad = _batch(
            ROOT0,
            ROOT1,
            _records(_record(1, ALICE, 2, 100_000_000, 0, h1), _record(1, MAKER, 1, 400_000_000, 800_000, h2))
        );
        strategy.anchor(_order(h1, h2));
        vm.expectRevert(NativeStrategy.InvalidRecord.selector);
        strategy.submit(bad, PROOF);
        require(strategy.consumedDepositCount() == 0, "atomic rejection");
        bytes memory good = _batch(
            ROOT0,
            ROOT1,
            _records(_record(1, MAKER, 1, 400_000_000, 800_000, goodOne), _record(1, ALICE, 2, 100_000_000, 0, goodTwo))
        );
        vm.expectRevert(NativeStrategy.InvalidAnchor.selector);
        strategy.submit(good, PROOF);
    }

    function testLaterOrdersAreFixedWhileAnEarlierBatchIsStillBeingProved() public {
        _deposit(MAKER, 400_000_000, 800_000);
        _deposit(ALICE, 100_000_000, 0);
        bytes32 h1 = bytes32(uint256(101));
        bytes32 h2 = bytes32(uint256(102));
        bytes32 h3 = bytes32(uint256(103));
        bytes memory first = _batch(
            ROOT0,
            ROOT1,
            _records(_record(1, MAKER, 1, 400_000_000, 800_000, h1), _record(1, ALICE, 2, 100_000_000, 0, h2))
        );
        strategy.anchor(_order(h1, h2));
        // A later order, more than one action window after the first batch was fixed.
        vm.warp(block.timestamp + 3600);
        bytes memory second =
            _batchAt(ROOT1, ROOT2, 102, _records(_record(4, ALICE, 0, 100_000_000, 120_000, h3), bytes("")));
        strategy.anchor(_order(h3, bytes32(0)));
        require(strategy.nextAnchor() == 0 && strategy.anchorEnd() == 2, "both wait");
        // The second proof may be ready first. It still settles second.
        vm.expectRevert(NativeStrategy.InvalidBatch.selector);
        strategy.submit(second, PROOF);
        strategy.submit(first, PROOF);
        strategy.submit(second, PROOF);
        (uint64 aliceUsdc, uint64 aliceBtc,) = strategy.balances(ALICE);
        require(aliceUsdc == 0 && aliceBtc == 120_000, "trade settled");
        require(strategy.headRoot() == ROOT2 && strategy.headVersion() == 103, "head");
        require(strategy.nextAnchor() == 2 && strategy.anchorEnd() == 2, "nothing waits");
    }

    function testABatchCannotUseTheOrderFixedForAnother() public {
        _deposit(MAKER, 400_000_000, 800_000);
        bytes32 h1 = bytes32(uint256(101));
        bytes32 h2 = bytes32(uint256(102));
        strategy.anchor(_order(h2, bytes32(0)));
        strategy.anchor(_order(h1, bytes32(0)));
        bytes memory values = _batch(ROOT0, ROOT1, _records(_record(1, MAKER, 1, 400_000_000, 800_000, h1), bytes("")));
        vm.expectRevert(NativeStrategy.InvalidAnchor.selector);
        strategy.submit(values, PROOF);
    }

    function testWaitingBatchesAreBoundedAndOnlyTheOperatorAddsThem() public {
        vm.prank(OTHER);
        vm.expectRevert(NativeStrategy.Unauthorized.selector);
        strategy.anchor(bytes32(uint256(1)));
        for (uint256 i = 1; i <= strategy.MAX_ANCHORS(); ++i) {
            strategy.anchor(bytes32(i));
        }
        vm.expectRevert(NativeStrategy.InvalidAnchor.selector);
        strategy.anchor(bytes32(uint256(99)));
    }

    function testAnExpiredBatchTakesTheOnesBuiltOnItWithIt() public {
        _deposit(MAKER, 400_000_000, 800_000);
        bytes32 h1 = bytes32(uint256(101));
        bytes memory values = _batch(ROOT0, ROOT1, _records(_record(1, MAKER, 1, 400_000_000, 800_000, h1), bytes("")));
        strategy.anchor(_order(h1, bytes32(0)));
        vm.warp(block.timestamp + 1 hours);
        strategy.anchor(bytes32(uint256(2)));
        vm.warp(block.timestamp + 47 hours + 1);
        vm.expectRevert(NativeStrategy.InvalidAnchor.selector);
        strategy.submit(values, PROOF);
        strategy.anchor(bytes32(uint256(3)));
        require(strategy.nextAnchor() == 2 && strategy.anchorEnd() == 3, "only the new order waits");
    }

    function testFreezeDropsEveryWaitingBatch() public {
        _deposit(MAKER, 400_000_000, 800_000);
        strategy.anchor(bytes32(uint256(1)));
        strategy.anchor(bytes32(uint256(2)));
        vm.warp(block.timestamp + 100);
        strategy.freeze();
        require(strategy.nextAnchor() == strategy.anchorEnd(), "nothing waits");
        vm.expectRevert(NativeStrategy.InvalidAnchor.selector);
        strategy.anchor(bytes32(uint256(3)));
    }

    function testOnlyPreRegisteredRosterCanDepositAndMakerSeedsExactlyOnce() public {
        vm.prank(OTHER);
        vm.expectRevert(NativeStrategy.InvalidDeposit.selector);
        strategy.deposit(1, 0);
        vm.prank(ALICE);
        vm.expectRevert(NativeStrategy.InvalidDeposit.selector);
        strategy.deposit(1, 0);
        _deposit(MAKER, 400_000_000, 800_000);
        vm.prank(MAKER);
        vm.expectRevert(NativeStrategy.InvalidDeposit.selector);
        strategy.deposit(1, 0);
    }

    function testOnlyAnEligibleOwnerWithExposureCanRequestRecovery() public {
        vm.prank(OTHER);
        vm.expectRevert(NativeStrategy.Unauthorized.selector);
        strategy.requestRecovery();
        vm.prank(ALICE);
        vm.expectRevert(NativeStrategy.Unauthorized.selector);
        strategy.requestRecovery();
        _deposit(MAKER, 400_000_000, 800_000);
        vm.prank(MAKER);
        strategy.requestRecovery();
        require(strategy.recoveryRequestedAt() != 0, "exposed maker can request");
    }

    function testProofAppliesSwapThenWithdrawalAndClaimsExactlyOnce() public {
        _settleDeposits();
        bytes32 swapHash = bytes32(uint256(201));
        bytes32 withdrawalHash = bytes32(uint256(202));
        bytes memory values = _batchAt(
            ROOT1,
            ROOT2,
            102,
            _records(
                _record(4, ALICE, 0, 100_000_000, 120_000, swapHash), _record(5, ALICE, 7, 0, 120_000, withdrawalHash)
            )
        );
        strategy.anchor(_order(swapHash, withdrawalHash));
        strategy.submit(values, PROOF);
        require(strategy.makerUsdc() == 500_000_000 && strategy.makerBtc() == 680_000, "maker trade");
        (uint64 aliceUsdc, uint64 aliceBtc,) = strategy.balances(ALICE);
        require(aliceUsdc == 0 && aliceBtc == 0, "withdrawal burn");
        uint256 before = btc.balanceOf(ALICE);
        vm.prank(ALICE);
        strategy.claimWithdrawal(7);
        require(btc.balanceOf(ALICE) == before + 120_000, "paid exact");
        vm.prank(ALICE);
        vm.expectRevert(NativeStrategy.AlreadyClaimed.selector);
        strategy.claimWithdrawal(7);
    }

    function testTimedFreezeSeparatesFrozenBalancesPendingRefundAndMakerResidual() public {
        _settleDeposits();
        _deposit(BOB, 90_000_000, 0); // never consumed, thus an exclusive refund right.
        vm.prank(BOB);
        strategy.requestRecovery();
        vm.warp(block.timestamp + 100);
        vm.prank(OTHER);
        strategy.freeze();
        uint256 makerUsdc = usdc.balanceOf(MAKER);
        uint256 makerBtc = btc.balanceOf(MAKER);
        uint256 aliceUsdc = usdc.balanceOf(ALICE);
        uint256 bobUsdc = usdc.balanceOf(BOB);
        vm.prank(ALICE);
        strategy.claimFrozenBalance();
        vm.prank(BOB);
        strategy.refundUnconsumed(3);
        vm.prank(MAKER);
        strategy.claimMakerResidual();
        require(usdc.balanceOf(ALICE) == aliceUsdc + 100_000_000, "alice free claim");
        require(usdc.balanceOf(BOB) == bobUsdc + 90_000_000, "pending refund");
        require(
            usdc.balanceOf(MAKER) == makerUsdc + 400_000_000 && btc.balanceOf(MAKER) == makerBtc + 800_000,
            "maker residual"
        );
        vm.prank(ALICE);
        vm.expectRevert(NativeStrategy.AlreadyClaimed.selector);
        strategy.claimFrozenBalance();
        vm.prank(ALICE);
        vm.expectRevert(NativeStrategy.Unauthorized.selector);
        strategy.refundUnconsumed(3);
        vm.prank(MAKER);
        vm.expectRevert(NativeStrategy.AlreadyClaimed.selector);
        strategy.claimMakerResidual();
    }

    function testRealPinnedVerifierRejectsJunkProof() public {
        NativeStrategy real = new NativeStrategy(
            address(new SP1Verifier()), KEY, INSTANCE, ROOT0, 100, MAKER, address(usdc), address(btc), 100, _owners()
        );
        bytes32 hash = bytes32(uint256(444));
        bytes memory values = _batch(ROOT0, ROOT1, _records(_record(0, ALICE, 0, 0, 0, hash), bytes("")));
        real.anchor(_order(hash, bytes32(0)));
        vm.expectRevert();
        real.submit(values, hex"00");
    }

    function _settleDeposits() private {
        _deposit(MAKER, 400_000_000, 800_000);
        _deposit(ALICE, 100_000_000, 0);
        bytes32 h1 = bytes32(uint256(101));
        bytes32 h2 = bytes32(uint256(102));
        bytes memory values = _batch(
            ROOT0,
            ROOT1,
            _records(_record(1, MAKER, 1, 400_000_000, 800_000, h1), _record(1, ALICE, 2, 100_000_000, 0, h2))
        );
        strategy.anchor(_order(h1, h2));
        strategy.submit(values, PROOF);
    }

    function _approve(address user) private {
        vm.prank(user);
        usdc.approve(address(strategy), type(uint256).max);
        vm.prank(user);
        btc.approve(address(strategy), type(uint256).max);
    }

    function _owners() private pure returns (address[] memory owners) {
        owners = new address[](2);
        owners[0] = ALICE;
        owners[1] = BOB;
    }

    function _deposit(address user, uint64 dollar, uint64 bitcoin) private {
        vm.prank(user);
        strategy.deposit(dollar, bitcoin);
    }

    function _batch(bytes32 preRoot, bytes32 postRoot, bytes memory records) private pure returns (bytes memory) {
        return _batchAt(preRoot, postRoot, 100, records);
    }

    function _batchAt(bytes32 preRoot, bytes32 postRoot, uint64 version, bytes memory records)
        private
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(
            bytes4(0x52564e4d),
            uint8(1),
            uint8(4),
            bytes2(uint16(records.length / 117)),
            INSTANCE,
            bytes8(version),
            preRoot,
            postRoot,
            records
        );
    }

    function _records(bytes memory first, bytes memory second) private pure returns (bytes memory) {
        return bytes.concat(first, second);
    }

    function _record(uint8 kind, address owner, uint64 index, uint64 dollar, uint64 bitcoin, bytes32 signedHash)
        private
        view
        returns (bytes memory)
    {
        return abi.encodePacked(
            kind,
            bytes20(owner),
            bytes8(index),
            bytes8(dollar),
            bytes8(bitcoin),
            bytes8(uint64(block.timestamp)),
            signedHash,
            bytes32(uint256(0x1000) + uint256(kind))
        );
    }

    function _order(bytes32 first, bytes32 second) private pure returns (bytes32) {
        return second == bytes32(0) ? sha256(abi.encodePacked(first)) : sha256(abi.encodePacked(first, second));
    }
}
