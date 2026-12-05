// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.28;

library StatementV1 {
    struct Transition {
        uint64 height;
        bytes32 predecessor;
        bytes32 preState;
        bytes32 postState;
        uint64 depositCount;
        bytes32 depositsHash;
        uint64 withdrawalCount;
        bytes32 withdrawalsHash;
    }

    function domain(
        bytes32 genesis,
        uint256 chainId,
        address inbox,
        address settlement,
        address vault,
        uint16 netuid,
        uint64 subnetRegistration,
        bytes32 programVKey
    ) internal pure returns (bytes32) {
        return sha256(
            abi.encodePacked(
                "ranvier/rollup-domain/v1",
                bytes1(0),
                genesis,
                chainId,
                inbox,
                settlement,
                vault,
                netuid,
                subnetRegistration,
                programVKey
            )
        );
    }

    function publicValues(bytes32 domainHash, Transition memory t, bytes memory batchData)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encodePacked(
            "ranvier/transition/v1",
            bytes1(0),
            domainHash,
            t.height,
            t.predecessor,
            t.preState,
            t.postState,
            t.depositCount,
            t.depositsHash,
            sha256(batchData),
            t.withdrawalCount,
            t.withdrawalsHash
        );
    }
}

/// Permissionless publication only. No function verifies proofs, accepts a state
/// root, authorizes a withdrawal, or calls any account or vault.
contract BatchAnnouncements {
    bytes32 public immutable GENESIS;
    address public immutable SETTLEMENT;
    address public immutable VAULT;
    uint16 public immutable NETUID;
    uint64 public immutable SUBNET_REGISTRATION;
    bytes32 public immutable PROGRAM_VKEY;

    event UnverifiedBatch(bytes32 indexed candidateId, address indexed publisher, bytes publicValues, bytes batchData);

    constructor(
        bytes32 genesis_,
        address settlement_,
        address vault_,
        uint16 netuid_,
        uint64 subnetRegistration_,
        bytes32 programVKey_
    ) {
        require(
            genesis_ != 0 && settlement_ != address(0) && vault_ != address(0) && programVKey_ != 0, "empty binding"
        );
        GENESIS = genesis_;
        SETTLEMENT = settlement_;
        VAULT = vault_;
        NETUID = netuid_;
        SUBNET_REGISTRATION = subnetRegistration_;
        PROGRAM_VKEY = programVKey_;
    }

    function domainHash() public view returns (bytes32) {
        return StatementV1.domain(
            GENESIS, block.chainid, address(this), SETTLEMENT, VAULT, NETUID, SUBNET_REGISTRATION, PROGRAM_VKEY
        );
    }

    function announce(StatementV1.Transition calldata t, bytes calldata batchData)
        external
        returns (bytes32 candidateId)
    {
        bytes memory values = StatementV1.publicValues(domainHash(), t, batchData);
        candidateId = sha256(values);
        emit UnverifiedBatch(candidateId, msg.sender, values, batchData);
    }
}
