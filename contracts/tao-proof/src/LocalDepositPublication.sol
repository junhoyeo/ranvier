// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// Value-free qualification only. No funds, proof acceptance, or head advance.
/// EVM canonical-chain inclusion is not a GRANDPA finality certificate.
contract LocalDepositPublication {
    struct Prefix {
        bytes32 digest;
        uint128 total;
        uint256 height;
    }

    struct Publication {
        bytes32 orderedInputs;
        bytes32 predecessor;
        uint64 epoch;
        uint64 visibleCount;
        uint256 height;
        uint256 timestamp;
        uint256 cutoff;
    }
    bytes32 public immutable instance;
    bytes32 public immutable head;
    uint64 public immutable epoch;
    uint256 public immutable maturity;
    uint256 public immutable window;
    uint64 public immutable limit;
    Prefix[] private records;
    mapping(bytes32 => Publication) private publications;

    error Invalid();

    constructor(bytes32 instance_, bytes32 head_, uint64 epoch_, uint256 maturity_, uint256 window_, uint64 limit_) {
        if (instance_ == 0 || maturity_ == 0 || window_ == 0 || limit_ == 0) revert Invalid();
        instance = instance_;
        head = head_;
        epoch = epoch_;
        maturity = maturity_;
        window = window_;
        limit = limit_;
        records.push(Prefix(0, 0, 0));
    }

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

    /// Synthetic records only; not a native deposit or custody operation.
    function append(bytes32 receiver, bytes32 refund, uint64 amount) external {
        if (receiver == 0 || refund == 0 || amount == 0 || records.length > type(uint64).max) revert Invalid();
        uint64 index = count();
        Prefix storage prev = records[index];
        bytes32 digest = sha256(
            abi.encodePacked(
                "ranvier/tao-deposit/v1", bytes1(0), instance, prev.digest, index, receiver, refund, amount
            )
        );
        records.push(Prefix(digest, prev.total + amount, block.number));
    }

    /// A publication has no exclusive reservation and no proof authority.
    function publish(bytes32 orderedInputs, bytes32 predecessor, uint64 epoch_) external returns (bytes32 id) {
        if (orderedInputs == 0 || predecessor != head || epoch_ != epoch || block.number < maturity) revert Invalid();
        uint64 visible = count();
        uint256 cutoff = block.number - maturity;
        id = sha256(
            abi.encode(
                "ranvier/local-publication/v2",
                block.chainid,
                address(this),
                instance,
                orderedInputs,
                predecessor,
                epoch_,
                visible,
                block.number,
                block.timestamp,
                cutoff
            )
        );
        if (publications[id].orderedInputs != 0) revert Invalid();
        publications[id] =
            Publication(orderedInputs, predecessor, epoch_, visible, block.number, block.timestamp, cutoff);
    }

    function publication(bytes32 id) external view returns (Publication memory) {
        return publications[id];
    }

    /// This is a proposed *new* public-values envelope, not v1 guest output.
    /// A future guest must independently derive the statement and commit these
    /// exact bytes before a verifier can use them as authority.
    function publicValues(bytes32 id, bytes calldata statementV1) public pure returns (bytes memory) {
        if (statementV1.length != 808) revert Invalid();
        return abi.encodePacked("ranvier/tao-proof/publication/v2", bytes1(0), id, statementV1);
    }

    /// Tests necessary conditions only; never verifies a proof or advances head.
    function precheck(
        bytes32 id,
        bytes32 orderedInputs,
        bytes32 predecessor,
        uint64 epoch_,
        uint64 oldCount,
        bytes32 oldDigest,
        uint128 oldTotal,
        uint64 endCount,
        bytes32 endDigest,
        uint128 endTotal
    ) external view {
        Publication storage p = publications[id];
        if (
            p.orderedInputs == 0 || p.orderedInputs != orderedInputs || p.predecessor != predecessor
                || predecessor != head || p.epoch != epoch_ || epoch_ != epoch || block.number < p.height
                || block.number - p.height > window || oldCount != 0 || endCount < oldCount || endCount > p.visibleCount
                || endCount - oldCount > limit
        ) revert Invalid();
        Prefix storage a = records[oldCount];
        Prefix storage b = records[endCount];
        if (
            a.digest != oldDigest || a.total != oldTotal || b.digest != endDigest || b.total != endTotal
                || (endCount != 0 && b.height > p.cutoff)
        ) revert Invalid();
        // Mandatory mature prefix, bounded by limit. Later arrivals do not alter it.
        uint64 target = oldCount;
        while (target < p.visibleCount && target - oldCount < limit && records[target + 1].height <= p.cutoff) {
            ++target;
        }
        if (endCount != target) revert Invalid();
    }
}
