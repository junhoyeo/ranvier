// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

interface InboxMappingV3 {
    function addressMapping(address) external view returns (bytes32);
}

interface InboxBalanceV3 {
    function getFreeBalance(bytes32) external view returns (uint256);
}

interface SettlementHeadV3 {
    function admissionOpen() external view returns (bool);
}

/// Private development inbox. The vault is the only forwarding target.
/// No withdrawal or refund implementation is provided. Do not fund.
contract NativePublicationInboxV3 {
    address private constant MAPPING_PRECOMPILE = address(0x80c);
    address private constant BALANCE_PRECOMPILE = address(0x80e);
    uint256 private constant WEI_PER_RAO = 1e9;

    struct Prefix {
        bytes32 digest;
        uint128 total;
        uint256 height;
    }

    bytes32 public immutable instance;
    uint256 public constant maturity = 2;
    uint64 public immutable MIN_DEPOSIT_RAO;
    /// Provisional: unqualified until proving-work capacity is calibrated.
    uint64 public constant MAX_DEPOSITS_PER_BATCH = 16;
    address public immutable VAULT;

    Prefix[] private records;

    event Deposit(
        uint64 indexed index, bytes32 indexed beneficiary, bytes32 indexed refund, uint64 rao, bytes32 digest
    );

    error Invalid();
    error NativeBalanceMismatch();

    constructor(
        bytes32 instance_,
        uint64 minDepositRao_,
        address vault_
    ) {
        if (
            block.chainid != 42 || instance_ == bytes32(0)
                || minDepositRao_ == 0 || vault_ == address(0) || msg.sender != vault_
        ) revert Invalid();
        instance = instance_;
        MIN_DEPOSIT_RAO = minDepositRao_;
        VAULT = vault_;
        records.push(Prefix(bytes32(0), 0, 0));
    }

    function limit() external pure returns (uint64) { return MAX_DEPOSITS_PER_BATCH; }

    function count() public view returns (uint64) {
        return uint64(records.length - 1);
    }

    function prefix(uint64 n) external view returns (bytes32, uint128) {
        Prefix storage p = records[n];
        return (p.digest, p.total);
    }

    function prefixHeight(uint64 n) external view returns (uint256) {
        return records[n].height;
    }

    /// The vault's native free balance in rao: the custody metric.
    function vaultFree() public view returns (uint256) {
        return
            InboxBalanceV3(BALANCE_PRECOMPILE)
                .getFreeBalance(InboxMappingV3(MAPPING_PRECOMPILE).addressMapping(VAULT));
    }

    /// One permissionless deposit. The exact wei is forwarded to the pinned
    /// vault, the vault's native free balance must rise by exactly the rao
    /// amount, and only then is the ordered prefix appended. A revert rolls
    /// the forward and the record back together; nothing is retained here.
    /// Unsolicited transfers do not reach this path and stay outside the book.
    function append(bytes32 receiver) external payable {
        if (
            !SettlementHeadV3(VAULT).admissionOpen() || receiver == bytes32(0) || msg.value < uint256(MIN_DEPOSIT_RAO) * WEI_PER_RAO || msg.value % WEI_PER_RAO != 0
                || msg.value / WEI_PER_RAO > type(uint64).max || records.length > type(uint64).max
        ) revert Invalid();
        uint256 quotient = msg.value / WEI_PER_RAO;
        bytes32 refund = InboxMappingV3(MAPPING_PRECOMPILE).addressMapping(msg.sender);
        if (refund == bytes32(0)) revert Invalid();
        uint256 beforeVault = vaultFree();
        (bool ok,) = VAULT.call{value: msg.value}("");
        if (!ok || vaultFree() != beforeVault + quotient) revert NativeBalanceMismatch();
        uint64 index = count();
        Prefix storage prev = records[index];
        uint64 rao = uint64(quotient);
        bytes32 digest = sha256(
            abi.encodePacked("ranvier/tao-deposit/v1", bytes1(0), instance, prev.digest, index, receiver, refund, rao)
        );
        records.push(Prefix(digest, prev.total + rao, block.number));
        emit Deposit(index, receiver, refund, rao, digest);
    }


}
