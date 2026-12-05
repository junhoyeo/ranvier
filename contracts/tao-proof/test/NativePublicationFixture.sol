// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {TaoProofStatement as S} from "../src/TaoProofStatement.sol";
import {ISP1Verifier} from "../src/ISP1Verifier.sol";

/// Private development-chain qualification only. No proof acceptance or payout.
/// EVM canonical-chain inclusion is not a GRANDPA finality certificate.
interface NativeMapping {
    function addressMapping(address) external view returns (bytes32);
}

interface NativeBalance {
    function getFreeBalance(bytes32) external view returns (uint256);
}

contract NativePublicationFixture {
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
        uint64 eligibleCount;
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
            block.chainid != 42 || instance_ == 0 || vkey_ == 0 || verifier_.code.length == 0 || verifierCodehash_ == 0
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
        nativeBaseline = freeBalance();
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

    uint256 private nativeBaseline;

    function freeBalance() public view returns (uint256) {
        bytes32 account = NativeMapping(address(0x80c)).addressMapping(address(this));
        return NativeBalance(address(0x80e)).getFreeBalance(account);
    }

    /// Private fixture only: permanently locks deposited native TAO, no payout.
    function append(bytes32 receiver) external payable {
        if (
            msg.sender != 0xf24FF3a9CF04c71Dbc94D0b566f7A27B94566cac || receiver == 0 || msg.value == 0
                || msg.value % 1e9 != 0 || msg.value / 1e9 > type(uint64).max || records.length > type(uint64).max
        ) revert Invalid();
        uint64 amount = uint64(msg.value / 1e9);
        uint256 actual = freeBalance();
        if (actual != nativeBaseline + amount) revert Invalid();
        bytes32 refund = NativeMapping(address(0x80c)).addressMapping(msg.sender);
        if (refund == 0) revert Invalid();
        uint64 index = count();
        Prefix storage prev = records[index];
        bytes32 digest = sha256(
            abi.encodePacked(
                "ranvier/tao-deposit/v1", bytes1(0), instance, prev.digest, index, receiver, refund, amount
            )
        );
        records.push(Prefix(digest, prev.total + amount, block.number));
        nativeBaseline = actual;
    }

    /// A publication has no exclusive reservation and no proof authority.
    function publish(bytes32 orderedInputs, uint64 inputCount, bytes32 predecessor, uint64 epoch_, uint8 mode)
        external
        returns (bytes32 id)
    {
        if (orderedInputs == 0 || predecessor != head || epoch_ != epoch || mode != 0 || block.number < maturity) revert Invalid();
        uint64 visible = count();
        uint256 cutoff = block.number - maturity;
        // Heights are monotonic because append records the inclusion block.
        uint64 lo = 0;
        uint64 hi = visible;
        while (lo < hi) {
            uint64 mid = lo + (hi - lo) / 2 + 1;
            if (records[mid].height <= cutoff) lo = mid;
            else hi = mid - 1;
        }
        Publication memory p = Publication(
            orderedInputs, predecessor, epoch_, inputCount, mode, visible, lo, block.number, block.timestamp, cutoff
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
                abi.encodePacked(
                    "ranvier/local-native-fixture-publication/v1", bytes1(0), chainId, vault, instance_, p.orderedInputs
                ),
                abi.encodePacked(
                    p.inputCount,
                    p.predecessor,
                    p.epoch,
                    p.mode,
                    p.visibleCount,
                    p.eligibleCount,
                    p.height,
                    p.timestamp,
                    p.cutoff
                )
            )
        );
    }

    function publication(bytes32 id) external view returns (Publication memory) {
        return publications[id];
    }

    /// Proposed fixture encoding only; no guest proves or verifier accepts it here.
    function publicValues(bytes32 id, S.Statement calldata s) public pure returns (bytes memory) {
        return bytes.concat(abi.encodePacked("ranvier/tao-proof/publication/v2", bytes1(0), id), S.encode(s));
    }

    /// Genesis-prefix eligibility diagnostic, not full statement admission.
    /// This fixture has no proof acceptance, head advance, or payout.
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
        uint64 target = p.eligibleCount < limit ? p.eligibleCount : limit;
        if (endCount != target) revert Invalid();
    }
}
