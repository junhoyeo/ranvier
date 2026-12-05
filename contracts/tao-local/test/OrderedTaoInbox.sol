// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

interface InboxMapping498 {
    function addressMapping(address) external view returns (bytes32);
}

interface InboxBalance498 {
    function getFreeBalance(bytes32) external view returns (uint256);
}

library TaoDepositDigest {
    function next(bytes32 instance, bytes32 previous, uint64 index, bytes32 receiver, bytes32 refund, uint64 amount)
        internal
        pure
        returns (bytes32)
    {
        return sha256(
            abi.encodePacked("ranvier/tao-deposit/v1", bytes1(0), instance, previous, index, receiver, refund, amount)
        );
    }
}

/// Disposable private-runtime experiment. Deposits are permanently locked: no payout exists.
contract OrderedTaoInbox {
    address private constant DRIVER = 0xf24FF3a9CF04c71Dbc94D0b566f7A27B94566cac;
    uint256 private constant WEI_PER_RAO = 1e9;
    bytes32 public immutable instance;
    uint256 private nativeBaseline;

    struct Prefix {
        bytes32 digest;
        uint128 amount;
    }
    Prefix[] private prefixes;
    event Deposit(
        uint64 indexed index, bytes32 indexed beneficiary, bytes32 indexed refund, uint64 rao, bytes32 digest
    );
    error InvalidDeposit();
    error NativeBalanceMismatch();

    constructor(bytes32 genesis, bytes32 policy) {
        require(block.chainid == 42 && block.number == 1 && msg.sender == DRIVER);
        require(genesis != 0 && blockhash(0) == genesis && policy != 0);
        instance = sha256(
            abi.encodePacked(
                "ranvier/tao-local-instance/v1", bytes1(0), block.chainid, genesis, address(this), "TAO", policy
            )
        );
        nativeBaseline = freeBalance();
        prefixes.push(Prefix(bytes32(0), 0));
    }

    function freeBalance() public view returns (uint256) {
        bytes32 cold = InboxMapping498(address(0x80c)).addressMapping(address(this));
        return InboxBalance498(address(0x80e)).getFreeBalance(cold);
    }

    function count() external view returns (uint64) {
        return uint64(prefixes.length - 1);
    }

    function prefix(uint64 count_) external view returns (bytes32, uint128) {
        Prefix memory p = prefixes[count_];
        return (p.digest, p.amount);
    }

    function deposit(bytes32 beneficiary) external payable {
        if (msg.sender != DRIVER || beneficiary == bytes32(0) || msg.value == 0 || msg.value % WEI_PER_RAO != 0) {
            revert InvalidDeposit();
        }
        uint256 quotient = msg.value / WEI_PER_RAO;
        if (quotient > type(uint64).max || prefixes.length > type(uint64).max) revert InvalidDeposit();
        uint256 actual = freeBalance();
        if (actual != nativeBaseline + quotient) revert NativeBalanceMismatch();
        uint64 index = uint64(prefixes.length - 1);
        uint64 rao = uint64(quotient);
        Prefix memory prev = prefixes[index];
        bytes32 refund = InboxMapping498(address(0x80c)).addressMapping(msg.sender);
        if (refund == bytes32(0)) revert InvalidDeposit();
        bytes32 digest = TaoDepositDigest.next(instance, prev.digest, index, beneficiary, refund, rao);
        prefixes.push(Prefix(digest, prev.amount + rao));
        nativeBaseline = actual;
        emit Deposit(index, beneficiary, refund, rao, digest);
    }
}
