// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {TaoProofStatement as S} from "./TaoProofStatement.sol";
import {ISP1Verifier} from "./ISP1Verifier.sol";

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
        uint64 inputCount;
        uint8 mode;
        uint64 visibleCount;
        uint256 height;
        uint256 timestamp;
        uint256 cutoff;
    }
    bytes32 public immutable instance;
    bytes32 public immutable head;
    bytes32 public immutable vkey;
    ISP1Verifier public immutable verifier;
    uint64 public immutable epoch;
    uint256 public immutable maturity;
    uint256 public immutable window;
    uint64 public immutable limit;
    Prefix[] private records;
    mapping(bytes32 => Publication) private publications;

    error Invalid();

    constructor(
        bytes32 instance_,
        bytes32 head_,
        bytes32 vkey_,
        address verifier_,
        bytes32 verifierCodehash_,
        uint64 epoch_,
        uint256 maturity_,
        uint256 window_,
        uint64 limit_
    ) {
        if (
            instance_ == 0 || vkey_ == 0 || verifier_.code.length == 0 || verifierCodehash_ == 0
                || verifier_.codehash != verifierCodehash_ || maturity_ == 0 || window_ == 0 || limit_ == 0
        ) {
            revert Invalid();
        }
        instance = instance_;
        vkey = vkey_;
        verifier = ISP1Verifier(verifier_);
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
    function publish(bytes32 orderedInputs, uint64 inputCount, bytes32 predecessor, uint64 epoch_, uint8 mode)
        external
        returns (bytes32 id)
    {
        if (orderedInputs == 0 || predecessor != head || epoch_ != epoch || mode != 0 || block.number < maturity) revert Invalid();
        uint64 visible = count();
        uint256 cutoff = block.number - maturity;
        Publication memory p = Publication(
            orderedInputs, predecessor, epoch_, inputCount, mode, visible, block.number, block.timestamp, cutoff
        );
        id = publicationId(block.chainid, address(this), instance, p);
        if (publications[id].orderedInputs != 0) revert Invalid();
        publications[id] = p;
    }

    /// Fixed-width packed bytes; u256 values are 32-byte big endian.
    function publicationId(uint256 chainId, address vault, bytes32 instance_, Publication memory p)
        public
        pure
        returns (bytes32)
    {
        return sha256(
            bytes.concat(
                abi.encodePacked("ranvier/local-publication/v2", bytes1(0), chainId, vault, instance_, p.orderedInputs),
                abi.encodePacked(
                    p.inputCount, p.predecessor, p.epoch, p.mode, p.visibleCount, p.height, p.timestamp, p.cutoff
                )
            )
        );
    }

    function publication(bytes32 id) external view returns (Publication memory) {
        return publications[id];
    }

    /// New guest public values; never reinterpret the historical v1 bytes.
    function publicValues(bytes32 id, S.Statement calldata s) public pure returns (bytes memory) {
        return bytes.concat(abi.encodePacked("ranvier/tao-proof/publication/v2", bytes1(0), id), S.encode(s));
    }

    /// Necessary checks on the exact statement sent to the verifier. No head
    /// advance or payout exists, regardless of the verifier outcome.
    function precheck(bytes32 id, S.Statement calldata s) public view {
        Publication storage p = publications[id];
        uint64 oldCount = s.oldState.depositsCount;
        uint64 endCount = s.newState.depositsCount;
        if (
            p.orderedInputs == 0 || s.instance != instance || s.vkey != vkey || p.orderedInputs != s.orderedInputs
                || p.inputCount != s.inputCount || p.predecessor != s.predecessor || s.predecessor != head
                || p.epoch != s.epoch || s.epoch != epoch || p.mode != s.mode || block.number < p.height
                || block.number - p.height > window || oldCount != 0 || endCount < oldCount || endCount > p.visibleCount
                || endCount - oldCount > limit
        ) revert Invalid();
        Prefix storage a = records[oldCount];
        Prefix storage b = records[endCount];
        if (
            a.digest != s.oldState.depositsDigest || a.total != s.oldState.depositsCumulative
                || b.digest != s.newState.depositsDigest || b.total != s.newState.depositsCumulative
                || (endCount != 0 && b.height > p.cutoff)
        ) revert Invalid();
        uint64 target = oldCount;
        while (target < p.visibleCount && target - oldCount < limit && records[target + 1].height <= p.cutoff) ++target;
        if (endCount != target) revert Invalid();
    }

    /// Reverts unless the pinned verifier accepts these exact v2 public values.
    /// Current guest has no v2 proof; success is not evidence of VM validity.
    function verify(bytes32 id, S.Statement calldata s, bytes calldata proof) external view {
        precheck(id, s);
        verifier.verifyProof(vkey, publicValues(id, s), proof);
    }
}
