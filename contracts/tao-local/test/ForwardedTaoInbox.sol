// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {InboxMapping498, InboxBalance498, TaoDepositDigest} from "./OrderedTaoInbox.sol";

/// Disposable receiving account. No release method exists.
contract ForwardedTaoVault {
    receive() external payable {}
}

/// Isolated intake experiment only. All funds sent to the vault are permanently locked.
contract ForwardedTaoInbox {
    address private constant DRIVER = 0xf24FF3a9CF04c71Dbc94D0b566f7A27B94566cac;
    uint256 private constant WEI_PER_RAO = 1e9;
    ForwardedTaoVault public immutable VAULT;
    bytes32 public immutable instance;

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
        VAULT = new ForwardedTaoVault();
        instance = sha256(
            abi.encodePacked(
                "ranvier/tao-local-forwarded-instance/v1",
                bytes1(0),
                block.chainid,
                genesis,
                address(this),
                address(VAULT),
                "TAO",
                policy
            )
        );
        prefixes.push(Prefix(bytes32(0), 0));
    }

    function vaultFree() public view returns (uint256) {
        bytes32 cold = InboxMapping498(address(0x80c)).addressMapping(address(VAULT));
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
        bytes32 refund = InboxMapping498(address(0x80c)).addressMapping(msg.sender);
        if (refund == bytes32(0)) revert InvalidDeposit();
        uint256 beforeBalance = vaultFree();
        (bool ok,) = address(VAULT).call{value: msg.value}("");
        if (!ok || vaultFree() != beforeBalance + quotient) revert NativeBalanceMismatch();
        uint64 index = uint64(prefixes.length - 1);
        uint64 rao = uint64(quotient);
        Prefix memory prev = prefixes[index];
        bytes32 digest = TaoDepositDigest.next(instance, prev.digest, index, beneficiary, refund, rao);
        prefixes.push(Prefix(digest, prev.amount + rao));
        emit Deposit(index, beneficiary, refund, rao, digest);
    }
}
