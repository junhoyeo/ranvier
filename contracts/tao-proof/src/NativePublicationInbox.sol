// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {ISP1Verifier} from "./ISP1Verifier.sol";

interface InboxMapping498 {
    function addressMapping(address) external view returns (bytes32);
}

interface InboxBalance498 {
    function getFreeBalance(bytes32) external view returns (uint256);
}

/// The head view of the paired settlement vault. Only the redemption that
/// deployed this inbox satisfies the immutable `VAULT` pairing.
interface SettlementHead {
    function acceptedHead() external view returns (bytes32);
}

/// The deposit-receiving half of the born-pinned native custody pair. This
/// inbox is deployed by the redemption vault's constructor, forwards every
/// accepted deposit's value to that vault, requires the vault's native free
/// balance to rise by exactly the deposited rao around the forward, and keeps
/// the ordered deposit prefix and publication storage the settlement side
/// reads. It is a value-free local artifact: private development-chain
/// controls, no proof, no payout, no admin, no upgrade path, and no retained
/// custody. Publications extend the paired settlement's current accepted
/// head, read live at publish time through the immutable `VAULT` pairing, so
/// successors of proven heads are publishable and the history is proved from
/// the zero genesis, never seeded. Do not deploy or fund it on a public
/// chain.
contract NativePublicationInbox {
    address private constant DRIVER = 0xf24FF3a9CF04c71Dbc94D0b566f7A27B94566cac;
    address private constant MAPPING_PRECOMPILE = address(0x80c);
    address private constant BALANCE_PRECOMPILE = address(0x80e);
    uint256 private constant WEI_PER_RAO = 1e9;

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
    bytes32 public immutable vkey;
    ISP1Verifier public immutable verifier;
    uint64 public immutable epoch;
    uint256 public immutable maturity;
    uint256 public immutable window;
    uint64 public immutable limit;
    address public immutable VAULT;

    Prefix[] private records;
    mapping(bytes32 => Publication) private publications;

    event Deposit(uint64 indexed index, bytes32 indexed beneficiary, bytes32 indexed refund, uint64 rao, bytes32 digest);

    error Invalid();
    error NativeBalanceMismatch();

    constructor(
        bytes32 instance_,
        bytes32 vkey_,
        address verifier_,
        bytes32 verifierCodehash_,
        uint64 epoch_,
        uint256 maturity_,
        uint256 window_,
        uint64 limit_,
        address vault_
    ) {
        if (
            block.chainid != 42 || instance_ == bytes32(0) || vkey_ == bytes32(0) || verifier_ == address(0)
                || verifier_.code.length == 0 || verifierCodehash_ == bytes32(0)
                || verifier_.codehash != verifierCodehash_ || maturity_ == 0 || window_ == 0 || limit_ == 0
                || vault_ == address(0) || msg.sender != vault_
        ) revert Invalid();
        instance = instance_;
        vkey = vkey_;
        verifier = ISP1Verifier(verifier_);
        epoch = epoch_;
        maturity = maturity_;
        window = window_;
        limit = limit_;
        VAULT = vault_;
        records.push(Prefix(bytes32(0), 0, 0));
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

    /// The vault's native free balance in rao: the custody metric.
    function vaultFree() public view returns (uint256) {
        return
            InboxBalance498(BALANCE_PRECOMPILE).getFreeBalance(
                InboxMapping498(MAPPING_PRECOMPILE).addressMapping(VAULT)
            );
    }

    /// One driver-submitted deposit. The exact wei is forwarded to the pinned
    /// vault, the vault's native free balance must rise by exactly the rao
    /// amount, and only then is the ordered prefix appended. A revert rolls
    /// the forward and the record back together; nothing is retained here.
    /// Unsolicited transfers do not reach this path and stay outside the book.
    function append(bytes32 receiver) external payable {
        if (
            msg.sender != DRIVER || receiver == bytes32(0) || msg.value == 0 || msg.value % WEI_PER_RAO != 0
                || msg.value / WEI_PER_RAO > type(uint64).max || records.length > type(uint64).max
        ) revert Invalid();
        uint256 quotient = msg.value / WEI_PER_RAO;
        bytes32 refund = InboxMapping498(MAPPING_PRECOMPILE).addressMapping(msg.sender);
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

    /// A publication has no exclusive reservation and no proof authority. It
    /// extends the paired settlement's current accepted head, read live at
    /// publish time: at genesis that head is the zero empty-outbox root, and
    /// after a proof advances it, only the new head is publishable, so the
    /// publication chain follows the proven history from genesis and is never
    /// seeded. A publication left behind by a later advance simply fails the
    /// settlement's own predecessor check.
    function publish(bytes32 orderedInputs, uint64 inputCount, bytes32 predecessor, uint64 epoch_, uint8 mode)
        external
        returns (bytes32 id)
    {
        if (
            orderedInputs == bytes32(0) || predecessor != SettlementHead(VAULT).acceptedHead() || epoch_ != epoch
                || mode != 0 || block.number < maturity
        ) revert Invalid();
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
            orderedInputs,
            predecessor,
            epoch_,
            inputCount,
            mode,
            visible,
            lo,
            block.number,
            block.timestamp,
            cutoff
        );
        id = publicationId(block.chainid, address(this), instance, p);
        if (publications[id].orderedInputs != bytes32(0)) revert Invalid();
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
                    "ranvier/local-native-inbox-publication/v1",
                    bytes1(0),
                    chainId,
                    vault,
                    instance_,
                    p.orderedInputs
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
}
