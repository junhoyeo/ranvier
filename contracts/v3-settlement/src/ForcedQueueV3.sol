// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

interface IForcedQueueVaultV3 {
    function admissionOpen() external view returns (bool);
}

/// FIFO data availability and resource reservations only. The paired vault must
/// verify a proof binding (start, end, prefixHash) before calling consume.
/// This contract does not validate signatures or transaction execution.
contract ForcedQueueV3 {
    uint256 public constant DEADLINE_BLOCKS = 7200;
    address public immutable VAULT;
    uint256 public immutable MAX_TX_WORK;
    uint256 public immutable WORK_OVERHEAD;
    uint256 public immutable BYTE_OVERHEAD;
    uint256 public immutable WORK_PER_BYTE;
    uint256 public immutable WORK_CAP;
    uint256 public immutable BYTE_CAP;
    uint256 public immutable BLOCK_ENTRY_CAP;
    uint256 public immutable BLOCK_WORK_CAP;
    uint256 public immutable BLOCK_BYTE_CAP;
    uint256 public immutable WORK_PRICE;
    /// @notice Maximum raw signed-transaction bytes admitted to the FIFO.
    /// @dev This must equal the pinned guest profile's
    /// `max_forced_tx_bytes`: accepting a larger head item would make the
    /// queue unprovable even though its deadline keeps advancing.
    uint256 public immutable MAX_TX_BYTES;

    struct Checkpoint {
        bytes32 hash;
        uint256 cumulativeWork;
        uint256 cumulativeBytes;
        uint256 deadline;
    }
    mapping(uint256 => Checkpoint) public checkpoints;
    mapping(uint256 => uint256) public enqueueBlock;
    mapping(uint256 => address) public enqueuer;
    mapping(uint256 => uint256) public enqueueFee;
    mapping(uint256 => bool) public feeRefundClaimed;
    mapping(address => uint256) public feeCredit;
    bool private withdrawing;
    uint256 public tail;
    uint256 public cursor;
    uint256 public outstandingWork;
    uint256 public outstandingBytes;
    uint256 public feeBalance;
    bool public closed;
    uint256 public lastEnqueueBlock;
    uint256 public blockEntries;
    uint256 public blockWork;
    uint256 public blockBytes;

    event Enqueued(uint256 indexed index, address indexed sender, bytes signedTransaction, uint256 reservedWork,
        uint256 deadline, bytes32 prefixHash);
    event Consumed(uint256 indexed start, uint256 indexed end, bytes32 prefixHash);

    constructor(address vault, uint256 maxTxWork, uint256 workOverhead, uint256 byteOverhead, uint256 workPerByte,
        uint256 batchWork, uint256 batchBytes, uint256 blockEntryCap, uint256 blockWorkCap,
        uint256 blockByteCap, uint256 workPrice, uint256 maxTxBytes)
    {
        require(vault != address(0) && maxTxWork > 0 && workOverhead > 0 && byteOverhead > 0
            && workPerByte > 0 && batchWork >= 2 && batchBytes >= 2 && blockEntryCap > 0 && blockWorkCap > 0
            && blockByteCap > 0 && workPrice > 0 && maxTxBytes > 0, "invalid configuration");

        // A forced item at the profile's exact byte cap must remain
        // admissible.  Otherwise an attacker could enqueue an L1-valid item
        // that the pinned guest is unable to consume before its deadline.
        require(maxTxWork <= type(uint256).max - workOverhead, "unusable limits");
        uint256 fixedWork = maxTxWork + workOverhead;
        require(
            maxTxBytes <= (type(uint256).max - fixedWork) / workPerByte
                && maxTxBytes <= type(uint256).max - byteOverhead,
            "unusable limits"
        );
        uint256 maximumWork = fixedWork + maxTxBytes * workPerByte;
        uint256 maximumBytes = byteOverhead + maxTxBytes;
        require(maximumWork <= batchWork / 2 && maximumWork <= blockWorkCap
            && maximumBytes <= batchBytes / 2 && maximumBytes <= blockByteCap, "unusable limits");
        require(maximumWork <= type(uint256).max / workPrice, "unusable fee");
        VAULT = vault;
        MAX_TX_WORK = maxTxWork;
        WORK_OVERHEAD = workOverhead;
        BYTE_OVERHEAD = byteOverhead;
        WORK_PER_BYTE = workPerByte;
        WORK_CAP = batchWork / 2;
        BYTE_CAP = batchBytes / 2;
        BLOCK_ENTRY_CAP = blockEntryCap;
        BLOCK_WORK_CAP = blockWorkCap;
        BLOCK_BYTE_CAP = blockByteCap;
        WORK_PRICE = workPrice;
        MAX_TX_BYTES = maxTxBytes;
        checkpoints[0].hash = keccak256(abi.encode("ranvier/forced-queue/v3", block.chainid, address(this)));
    }

    /// Every entry reserves the same maximum execution work, plus fixed and
    /// byte-dependent overhead. The guest must enforce the same maximum.
    function enqueue(bytes calldata signedTransaction) external payable {
        require(!closed && IForcedQueueVaultV3(VAULT).admissionOpen(), "queue closed");
        require(signedTransaction.length > 0 && signedTransaction.length <= MAX_TX_BYTES, "invalid entry size");
        uint256 work = MAX_TX_WORK + WORK_OVERHEAD + signedTransaction.length * WORK_PER_BYTE;
        uint256 size = signedTransaction.length + BYTE_OVERHEAD;
        require(msg.value == work * WORK_PRICE, "incorrect fee");
        require(outstandingWork + work <= WORK_CAP && outstandingBytes + size <= BYTE_CAP, "queue cap");
        if (lastEnqueueBlock != block.number) {
            lastEnqueueBlock = block.number;
            blockEntries = 0;
            blockWork = 0;
            blockBytes = 0;
        }
        require(blockEntries + 1 <= BLOCK_ENTRY_CAP && blockWork + work <= BLOCK_WORK_CAP
            && blockBytes + size <= BLOCK_BYTE_CAP, "block cap");
        blockEntries++;
        blockWork += work;
        blockBytes += size;
        outstandingWork += work;
        outstandingBytes += size;
        feeBalance += msg.value;
        uint256 index = tail;
        enqueueBlock[index] = block.number;
        enqueuer[index] = msg.sender;
        enqueueFee[index] = msg.value;
        Checkpoint storage previous = checkpoints[index];
        uint256 deadline = block.number + DEADLINE_BLOCKS;
        bytes32 hash = keccak256(abi.encode(previous.hash, index, msg.sender, keccak256(signedTransaction), deadline));
        checkpoints[index + 1] = Checkpoint(hash, previous.cumulativeWork + work, previous.cumulativeBytes + size, deadline);
        tail = index + 1;
        emit Enqueued(index, msg.sender, signedTransaction, work, deadline, hash);
    }

    /// Number of entries due at the anchor. Enqueue blocks are nondecreasing.
    function dueAt(uint256 anchor) external view returns (uint256) {
        if (anchor < DEADLINE_BLOCKS) return 0;
        uint256 cutoff = anchor - DEADLINE_BLOCKS;
        uint256 lo;
        uint256 hi = tail;
        while (lo < hi) {
            uint256 mid = lo + (hi - lo) / 2;
            if (enqueueBlock[mid] <= cutoff) lo = mid + 1;
            else hi = mid;
        }
        return lo;
    }

    /// `end` is exclusive. A verified proof must bind the queue's domain-bound
    /// prefix hash as well as both indices; the vault is responsible for this.
    function consume(uint256 start, uint256 end, bytes32 prefixHash, address submitter) external {
        require(msg.sender == VAULT && submitter != address(0), "only vault");
        require(start == cursor && end >= start && end <= tail, "invalid range");
        Checkpoint storage finish = checkpoints[end];
        require(prefixHash == finish.hash, "prefix mismatch");
        Checkpoint storage begin = checkpoints[start];
        outstandingWork -= finish.cumulativeWork - begin.cumulativeWork;
        outstandingBytes -= finish.cumulativeBytes - begin.cumulativeBytes;
        feeCredit[submitter] += (finish.cumulativeWork - begin.cumulativeWork) * WORK_PRICE;
        cursor = end;
        emit Consumed(start, end, prefixHash);
    }

    function close() external {
        require(msg.sender == VAULT, "only vault");
        closed = true;
    }

    /// After escape, an unconsumed item's fee belongs to its original payer.
    function claimEscapedFee(uint256 index) external {
        require(closed && index >= cursor && index < tail && !feeRefundClaimed[index], "invalid refund");
        feeRefundClaimed[index] = true;
        feeCredit[enqueuer[index]] += enqueueFee[index];
    }

    function withdrawFeeCredit() external {
        require(!withdrawing, "reentrant");
        uint256 amount = feeCredit[msg.sender];
        require(amount != 0, "no credit");
        withdrawing = true;
        feeCredit[msg.sender] = 0;
        feeBalance -= amount;
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok, "fee transfer failed");
        withdrawing = false;
    }
}
