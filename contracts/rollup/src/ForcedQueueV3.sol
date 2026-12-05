// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.28;

/// FIFO data availability and resource reservations only. The paired vault must
/// verify a proof binding (start, end, prefixHash) before calling consume.
/// This contract does not validate signatures or transaction execution.
contract ForcedQueueV3 {
    uint256 public constant DEADLINE_BLOCKS = 7200;
    address public immutable VAULT;
    uint256 public immutable MAX_TX_WORK;
    uint256 public immutable WORK_OVERHEAD;
    uint256 public immutable BYTE_OVERHEAD;
    uint256 public immutable WORK_CAP;
    uint256 public immutable BYTE_CAP;
    uint256 public immutable BLOCK_ENTRY_CAP;
    uint256 public immutable BLOCK_WORK_CAP;
    uint256 public immutable BLOCK_BYTE_CAP;
    uint256 public immutable WORK_PRICE;

    struct Checkpoint {
        bytes32 hash;
        uint256 cumulativeWork;
        uint256 cumulativeBytes;
        uint256 deadline;
    }
    mapping(uint256 => Checkpoint) public checkpoints;
    uint256 public tail;
    uint256 public cursor;
    uint256 public outstandingWork;
    uint256 public outstandingBytes;
    uint256 public feeBalance;
    uint256 public lastEnqueueBlock;
    uint256 public blockEntries;
    uint256 public blockWork;
    uint256 public blockBytes;

    event Enqueued(uint256 indexed index, address indexed sender, bytes signedTransaction, uint256 declaredWork,
        uint256 deadline, bytes32 prefixHash);
    event Consumed(uint256 indexed start, uint256 indexed end, bytes32 prefixHash);

    constructor(address vault, uint256 maxTxWork, uint256 workOverhead, uint256 byteOverhead,
        uint256 batchWork, uint256 batchBytes, uint256 blockEntryCap, uint256 blockWorkCap,
        uint256 blockByteCap, uint256 workPrice)
    {
        require(vault != address(0) && maxTxWork > 0 && workOverhead > 0 && byteOverhead > 0
            && batchWork >= 2 && batchBytes >= 2 && blockEntryCap > 0 && blockWorkCap > 0
            && blockByteCap > 0 && workPrice > 0, "invalid configuration");
        VAULT = vault;
        MAX_TX_WORK = maxTxWork;
        WORK_OVERHEAD = workOverhead;
        BYTE_OVERHEAD = byteOverhead;
        WORK_CAP = batchWork / 2;
        BYTE_CAP = batchBytes / 2;
        BLOCK_ENTRY_CAP = blockEntryCap;
        BLOCK_WORK_CAP = blockWorkCap;
        BLOCK_BYTE_CAP = blockByteCap;
        WORK_PRICE = workPrice;
        checkpoints[0].hash = keccak256(abi.encode("ranvier/forced-queue/v3", block.chainid, address(this)));
    }

    /// Admission is disabled until canonical signed transaction parsing and the
    /// pinned proving-work formula are implemented and matched by the guest.
    function enqueue(bytes calldata) external payable {
        revert("admission unavailable");
    }

    /// `end` is exclusive. A verified proof must bind the queue's domain-bound
    /// prefix hash as well as both indices; the vault is responsible for this.
    function consume(uint256 start, uint256 end, bytes32 prefixHash) external {
        require(msg.sender == VAULT, "only vault");
        require(start == cursor && end > start && end <= tail, "invalid range");
        Checkpoint storage finish = checkpoints[end];
        require(prefixHash == finish.hash, "prefix mismatch");
        Checkpoint storage begin = checkpoints[start];
        outstandingWork -= finish.cumulativeWork - begin.cumulativeWork;
        outstandingBytes -= finish.cumulativeBytes - begin.cumulativeBytes;
        cursor = end;
        emit Consumed(start, end, prefixHash);
    }

    function withdrawFees() external {
        require(msg.sender == VAULT, "only vault");
        uint256 amount = feeBalance;
        feeBalance = 0;
        (bool ok,) = VAULT.call{value: amount}("");
        require(ok, "fee transfer failed");
    }
}
