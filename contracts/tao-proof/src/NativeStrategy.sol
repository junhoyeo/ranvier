// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {ISP1Verifier} from "./ISP1Verifier.sol";

interface INativeStrategyToken {
    function balanceOf(address account) external view returns (uint256);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
}

/// @notice Value-bearing, test-only settlement endpoint for Ranvier Native Market v1.
/// @dev Its only state advancement path is a proof over the fixed RVNM byte layout.
/// The profile has no privileged root setter and deliberately supports only free
/// balances plus one immutable maker residual; LP and lending rights are out of scope.
contract NativeStrategy {
    uint16 public constant MAX_OWNERS = 16;
    uint16 public constant MAX_BATCH = 16;
    uint256 public constant HEADER_BYTES = 112;
    uint256 public constant RECORD_BYTES = 117;
    uint64 public constant ANCHOR_WINDOW = 600;
    /// @dev Proof generation can take hours; this is intentionally separate
    /// from the much shorter authenticated Move-action time window.
    uint64 public constant ANCHOR_LIFETIME = 48 hours;
    /// @dev Batches whose order is fixed but not settled yet. Their proofs can be made at the same time.
    uint64 public constant MAX_ANCHORS = 16;

    struct Anchor {
        bytes32 orderDigest;
        uint64 timestamp;
        uint64 blockNumber;
    }

    struct Deposit {
        address owner;
        uint64 usdc;
        uint64 btc;
        bool refunded;
    }

    struct Balance {
        uint64 usdc;
        uint64 btc;
        bool frozenClaimed;
    }

    struct WithdrawalClaim {
        uint64 usdc;
        uint64 btc;
        bool paid;
    }

    ISP1Verifier public immutable verifier;
    bytes32 public immutable programKey;
    bytes32 public immutable instance;
    bytes32 public immutable genesisRoot;
    uint64 public immutable genesisVersion;
    address public immutable maker;
    address public immutable operator;
    INativeStrategyToken public immutable usdcToken;
    INativeStrategyToken public immutable btcToken;
    bytes32 public immutable verifierCodehash;
    uint64 public immutable inactivityDelay;

    bytes32 public headRoot;
    uint64 public headVersion;
    uint64 public depositCount;
    uint64 public consumedDepositCount;
    uint64 public lastAcceptedAt;
    uint64 public recoveryRequestedAt;
    bool public frozen;
    /// @notice Anchors from `nextAnchor` up to, not including, `anchorEnd` wait for settlement in that order.
    mapping(uint64 => Anchor) public anchors;
    uint64 public nextAnchor;
    uint64 public anchorEnd;

    uint64 public makerUsdc;
    uint64 public makerBtc;
    bool public makerClaimed;
    address[] private _owners;
    mapping(address => uint16) private _ownerSlotPlusOne;
    mapping(address => Balance) public balances;
    /// @notice Sum of issued, unpaid in-kind withdrawal rights per owner.
    mapping(address => Balance) public claimable;
    mapping(address => uint64[]) private _withdrawalNonces;
    mapping(uint64 => Deposit) public deposits;
    mapping(bytes32 => WithdrawalClaim) public withdrawalClaims;
    mapping(bytes32 => bool) public acceptedBatches;

    event Deposited(uint64 indexed depositId, address indexed owner, uint64 usdc, uint64 btc);
    /// @dev `root` and `version` are the settled head when the order was fixed. Earlier anchors may still be waiting.
    event Anchored(
        bytes32 indexed orderDigest, bytes32 indexed root, uint64 version, uint64 timestamp, uint64 blockNumber
    );
    event Accepted(bytes32 indexed batchDigest, bytes32 indexed postRoot, uint64 postVersion, uint64 consumedDeposits);
    event WithdrawalIssued(bytes32 indexed claimId, address indexed owner, uint64 usdc, uint64 btc);
    event WithdrawalClaimed(bytes32 indexed claimId, address indexed owner, uint64 usdc, uint64 btc);
    event RecoveryRequested(address indexed caller, uint64 timestamp);
    event Frozen(bytes32 indexed root, uint64 version, uint64 consumedDeposits);
    event FrozenBalanceClaimed(address indexed owner, uint64 usdc, uint64 btc);
    event DepositRefunded(uint64 indexed depositId, address indexed owner, uint64 usdc, uint64 btc);
    event MakerResidualClaimed(address indexed maker, uint64 usdc, uint64 btc);

    error InvalidProfile();
    error InvalidTokenTransfer();
    error TooManyOwners();
    error UnknownOwner();
    error InvalidDeposit();
    error InvalidAnchor();
    error InvalidProof();
    error InvalidBatch();
    error InvalidRecord();
    error FrozenState();
    error NotFrozen();
    error Unauthorized();
    error AlreadyClaimed();
    error RecoveryNotDue();

    constructor(
        address verifier_,
        bytes32 programKey_,
        bytes32 instance_,
        bytes32 genesisRoot_,
        uint64 genesisVersion_,
        address maker_,
        address usdc_,
        address btc_,
        uint64 inactivityDelay_,
        address[] memory owners_
    ) {
        if (
            (block.chainid != 31337 && block.chainid != 42) || verifier_.code.length == 0 || programKey_ == bytes32(0)
                || instance_ == bytes32(0) || genesisRoot_ == bytes32(0) || maker_ == address(0)
                || usdc_.code.length == 0 || btc_.code.length == 0 || usdc_ == btc_ || inactivityDelay_ == 0
        ) revert InvalidProfile();
        verifier = ISP1Verifier(verifier_);
        verifierCodehash = verifier_.codehash;
        programKey = programKey_;
        instance = instance_;
        genesisRoot = genesisRoot_;
        genesisVersion = genesisVersion_;
        headRoot = genesisRoot_;
        headVersion = genesisVersion_;
        maker = maker_;
        operator = msg.sender;
        usdcToken = INativeStrategyToken(usdc_);
        btcToken = INativeStrategyToken(btc_);
        inactivityDelay = inactivityDelay_;
        lastAcceptedAt = uint64(block.timestamp);
        _register(maker_);
        for (uint256 i; i < owners_.length; ++i) {
            if (owners_[i] == maker_ || owners_[i] == address(0) || _ownerSlotPlusOne[owners_[i]] != 0) {
                revert InvalidProfile();
            }
            _register(owners_[i]);
        }
    }

    function ownerCount() external view returns (uint256) {
        return _owners.length;
    }

    function ownerAt(uint256 index) external view returns (address) {
        return _owners[index];
    }

    function isRegistered(address owner) external view returns (bool) {
        return _ownerSlotPlusOne[owner] != 0;
    }

    /// @notice Enumerates only this owner's issued withdrawal nonce history.
    /// @dev Callers must still inspect `withdrawalClaims` because paid claims
    /// remain in this append-only reconstruction index.
    function withdrawalNonceCount(address owner) external view returns (uint256) {
        return _withdrawalNonces[owner].length;
    }

    function withdrawalNonceAt(address owner, uint256 index) external view returns (uint64) {
        return _withdrawalNonces[owner][index];
    }

    function withdrawalClaimId(address owner, uint64 nonce) public view returns (bytes32) {
        return sha256(abi.encodePacked("ranvier/native-market/withdrawal/v1", bytes1(0), instance, owner, nonce));
    }

    /// @notice Records a token transfer exactly once. A later proof consumes it in strict ID order.
    function deposit(uint64 usdc, uint64 btc) external returns (uint64 id) {
        if (
            frozen || (usdc == 0 && btc == 0) || depositCount == type(uint64).max || _ownerSlotPlusOne[msg.sender] == 0
                || (depositCount == 0 && msg.sender != maker) || (depositCount != 0 && msg.sender == maker)
        ) revert InvalidDeposit();
        _pull(usdcToken, msg.sender, usdc);
        _pull(btcToken, msg.sender, btc);
        id = ++depositCount;
        deposits[id] = Deposit({owner: msg.sender, usdc: usdc, btc: btc, refunded: false});
        emit Deposited(id, msg.sender, usdc, btc);
    }

    /// @notice Commits one exact signed-transition order before proof generation.
    /// @dev Several batches can wait at once, so proving one does not stop the next from being ordered.
    /// Each batch builds on the one before it. Once the first has expired, none of the others can settle either.
    function anchor(bytes32 orderDigest) external {
        if (msg.sender != operator) revert Unauthorized();
        if (frozen || orderDigest == bytes32(0)) revert InvalidAnchor();
        if (nextAnchor != anchorEnd && block.timestamp > anchors[nextAnchor].timestamp + ANCHOR_LIFETIME) {
            nextAnchor = anchorEnd;
        }
        if (anchorEnd - nextAnchor == MAX_ANCHORS) revert InvalidAnchor();
        anchors[anchorEnd++] = Anchor(orderDigest, uint64(block.timestamp), uint64(block.number));
        emit Anchored(orderDigest, headRoot, headVersion, uint64(block.timestamp), uint64(block.number));
    }

    /// @notice Verifies and applies an RVNM batch. No caller may set a root or balances directly.
    function submit(bytes calldata values, bytes calldata proof) external {
        if (frozen || values.length < HEADER_BYTES || verifierCodehash != address(verifier).codehash) {
            revert InvalidProof();
        }
        uint16 count = _u16(values, 6);
        if (count == 0 || count > MAX_BATCH || values.length != HEADER_BYTES + uint256(count) * RECORD_BYTES) {
            revert InvalidBatch();
        }
        if (
            _u32(values, 0) != 0x52564e4d || _u8(values, 4) != 1 || _u8(values, 5) != 4 || _word(values, 8) != instance
                || _u64(values, 40) != headVersion || _word(values, 48) != headRoot
        ) revert InvalidBatch();
        bytes32 postRoot = _word(values, 80);
        if (postRoot == bytes32(0) || _u64(values, 40) + count < _u64(values, 40)) revert InvalidBatch();
        Anchor memory first = anchors[nextAnchor];
        if (
            nextAnchor == anchorEnd || block.timestamp > first.timestamp + ANCHOR_LIFETIME
                || _orderDigest(values, count) != first.orderDigest
        ) revert InvalidAnchor();
        verifier.verifyProof(programKey, values, proof);
        bytes32 batchDigest = sha256(values);
        if (acceptedBatches[batchDigest]) revert InvalidBatch();

        uint64 priorTimestamp;
        for (uint256 i; i < count; ++i) {
            uint256 offset = HEADER_BYTES + i * RECORD_BYTES;
            uint64 timestamp = _u64(values, offset + 45);
            if (
                timestamp < priorTimestamp || timestamp > first.timestamp || timestamp + ANCHOR_WINDOW < first.timestamp
            ) {
                revert InvalidRecord();
            }
            priorTimestamp = timestamp;
            _apply(values, offset);
        }
        headRoot = postRoot;
        headVersion += count;
        lastAcceptedAt = uint64(block.timestamp);
        acceptedBatches[batchDigest] = true;
        delete anchors[nextAnchor++];
        emit Accepted(batchDigest, postRoot, headVersion, consumedDepositCount);
    }

    function requestRecovery() external {
        if (frozen || !_hasExposure(msg.sender)) revert Unauthorized();
        if (recoveryRequestedAt == 0) {
            recoveryRequestedAt = uint64(block.timestamp);
            emit RecoveryRequested(msg.sender, recoveryRequestedAt);
        }
    }

    /// @notice Permissionless terminal freeze from the last accepted proof checkpoint.
    function freeze() external {
        if (frozen) revert FrozenState();
        uint64 due = lastAcceptedAt + inactivityDelay;
        if (recoveryRequestedAt != 0 && recoveryRequestedAt + inactivityDelay < due) {
            due = recoveryRequestedAt + inactivityDelay;
        }
        if (block.timestamp < due) revert RecoveryNotDue();
        frozen = true;
        nextAnchor = anchorEnd;
        emit Frozen(headRoot, headVersion, consumedDepositCount);
    }

    function claimWithdrawal(uint64 nonce) external {
        bytes32 id = withdrawalClaimId(msg.sender, nonce);
        WithdrawalClaim storage claim = withdrawalClaims[id];
        if (claim.paid || (claim.usdc == 0 && claim.btc == 0)) revert AlreadyClaimed();
        claim.paid = true;
        claimable[msg.sender].usdc -= claim.usdc;
        claimable[msg.sender].btc -= claim.btc;
        _push(usdcToken, msg.sender, claim.usdc);
        _push(btcToken, msg.sender, claim.btc);
        emit WithdrawalClaimed(id, msg.sender, claim.usdc, claim.btc);
    }

    function claimFrozenBalance() external {
        if (!frozen) revert NotFrozen();
        if (msg.sender == maker || _ownerSlotPlusOne[msg.sender] == 0) revert Unauthorized();
        Balance storage balance = balances[msg.sender];
        if (balance.frozenClaimed) revert AlreadyClaimed();
        balance.frozenClaimed = true;
        uint64 usdc = balance.usdc;
        uint64 btc = balance.btc;
        balance.usdc = 0;
        balance.btc = 0;
        _push(usdcToken, msg.sender, usdc);
        _push(btcToken, msg.sender, btc);
        emit FrozenBalanceClaimed(msg.sender, usdc, btc);
    }

    function refundUnconsumed(uint64 id) external {
        if (!frozen || id == 0 || id <= consumedDepositCount || id > depositCount) revert InvalidDeposit();
        Deposit storage deposit_ = deposits[id];
        if (msg.sender != deposit_.owner || deposit_.refunded) revert Unauthorized();
        deposit_.refunded = true;
        _push(usdcToken, msg.sender, deposit_.usdc);
        _push(btcToken, msg.sender, deposit_.btc);
        emit DepositRefunded(id, msg.sender, deposit_.usdc, deposit_.btc);
    }

    function claimMakerResidual() external {
        if (!frozen) revert NotFrozen();
        if (msg.sender != maker) revert Unauthorized();
        if (makerClaimed) revert AlreadyClaimed();
        makerClaimed = true;
        uint64 usdc = makerUsdc;
        uint64 btc = makerBtc;
        makerUsdc = 0;
        makerBtc = 0;
        _push(usdcToken, maker, usdc);
        _push(btcToken, maker, btc);
        emit MakerResidualClaimed(maker, usdc, btc);
    }

    function _apply(bytes calldata values, uint256 offset) private {
        uint8 kind = _u8(values, offset);
        address owner = _address(values, offset + 1);
        uint64 index = _u64(values, offset + 21);
        uint64 usdc = _u64(values, offset + 29);
        uint64 btc = _u64(values, offset + 37);
        bytes32 signedHash = _word(values, offset + 53);
        bytes32 outputHash = _word(values, offset + 85);
        if (signedHash == bytes32(0) || outputHash == bytes32(0)) revert InvalidRecord();
        if (kind == 0) {
            if (owner == address(0) || index != 0 || usdc != 0 || btc != 0) revert InvalidRecord();
        } else if (kind == 1) {
            if (index != consumedDepositCount + 1 || index > depositCount) revert InvalidRecord();
            Deposit storage d = deposits[index];
            if (d.owner != owner || d.usdc != usdc || d.btc != btc || d.refunded) revert InvalidRecord();
            consumedDepositCount = index;
            if (index == 1) {
                if (owner != maker) revert InvalidRecord();
                makerUsdc = _add(makerUsdc, usdc);
                makerBtc = _add(makerBtc, btc);
            } else {
                if (owner == maker) revert InvalidRecord();
                Balance storage b = _balance(owner);
                b.usdc = _add(b.usdc, usdc);
                b.btc = _add(b.btc, btc);
            }
        } else if (kind == 2 || kind == 3) {
            // Control nonce zero is the first valid grant/revoke nonce.
            if (usdc != 0 || btc != 0 || _ownerSlotPlusOne[owner] == 0) revert InvalidRecord();
        } else if (kind == 4) {
            if (owner == maker || index == type(uint64).max || usdc == 0 || btc == 0) revert InvalidRecord();
            Balance storage b = _balance(owner);
            if (b.usdc < usdc || makerBtc < btc) revert InvalidRecord();
            b.usdc -= usdc;
            b.btc = _add(b.btc, btc);
            makerUsdc = _add(makerUsdc, usdc);
            makerBtc -= btc;
        } else if (kind == 5) {
            if (owner == maker || index == type(uint64).max || (usdc == 0 && btc == 0)) revert InvalidRecord();
            Balance storage b = _balance(owner);
            if (b.usdc < usdc || b.btc < btc) revert InvalidRecord();
            bytes32 id = withdrawalClaimId(owner, index);
            WithdrawalClaim storage claim = withdrawalClaims[id];
            if (claim.usdc != 0 || claim.btc != 0 || claim.paid) revert InvalidRecord();
            b.usdc -= usdc;
            b.btc -= btc;
            claim.usdc = usdc;
            claim.btc = btc;
            claimable[owner].usdc = _add(claimable[owner].usdc, usdc);
            claimable[owner].btc = _add(claimable[owner].btc, btc);
            _withdrawalNonces[owner].push(index);
            emit WithdrawalIssued(id, owner, usdc, btc);
        } else {
            revert InvalidRecord();
        }
    }

    function _balance(address owner) private returns (Balance storage) {
        if (_ownerSlotPlusOne[owner] == 0 || owner == maker) revert UnknownOwner();
        return balances[owner];
    }

    function _register(address owner) private {
        if (_ownerSlotPlusOne[owner] != 0) return;
        if (_owners.length == MAX_OWNERS) revert TooManyOwners();
        _owners.push(owner);
        _ownerSlotPlusOne[owner] = uint16(_owners.length);
    }

    function _hasExposure(address owner) private view returns (bool) {
        Balance storage balance = balances[owner];
        Balance storage pending = claimable[owner];
        if (balance.usdc != 0 || balance.btc != 0 || pending.usdc != 0 || pending.btc != 0) return true;
        for (uint256 i = uint256(consumedDepositCount) + 1; i <= depositCount; ++i) {
            if (deposits[uint64(i)].owner == owner && !deposits[uint64(i)].refunded) return true;
        }
        return owner == maker && (makerUsdc != 0 || makerBtc != 0);
    }

    function _pull(INativeStrategyToken token, address from, uint64 amount) private {
        if (amount == 0) return;
        uint256 beforeVault = token.balanceOf(address(this));
        uint256 beforeOwner = token.balanceOf(from);
        if (
            !token.transferFrom(from, address(this), amount) || token.balanceOf(address(this)) != beforeVault + amount
                || token.balanceOf(from) != beforeOwner - amount
        ) revert InvalidTokenTransfer();
    }

    function _push(INativeStrategyToken token, address to, uint64 amount) private {
        if (amount == 0) return;
        uint256 beforeVault = token.balanceOf(address(this));
        uint256 beforeOwner = token.balanceOf(to);
        if (
            !token.transfer(to, amount) || token.balanceOf(address(this)) != beforeVault - amount
                || token.balanceOf(to) != beforeOwner + amount
        ) revert InvalidTokenTransfer();
    }

    function _orderDigest(bytes calldata values, uint16 count) private pure returns (bytes32) {
        bytes memory hashes = new bytes(uint256(count) * 32);
        for (uint256 i; i < count; ++i) {
            bytes32 signedHash = _word(values, HEADER_BYTES + i * RECORD_BYTES + 53);
            assembly ("memory-safe") { mstore(add(add(hashes, 32), mul(i, 32)), signedHash) }
        }
        return sha256(hashes);
    }

    function _add(uint64 a, uint64 b) private pure returns (uint64 c) {
        unchecked {
            c = a + b;
        }
        if (c < a) revert InvalidRecord();
    }

    function _u8(bytes calldata value, uint256 offset) private pure returns (uint8 result) {
        assembly ("memory-safe") { result := byte(0, calldataload(add(value.offset, offset))) }
    }

    function _u16(bytes calldata value, uint256 offset) private pure returns (uint16 result) {
        assembly ("memory-safe") { result := shr(240, calldataload(add(value.offset, offset))) }
    }

    function _u32(bytes calldata value, uint256 offset) private pure returns (bytes4 result) {
        assembly ("memory-safe") { result := calldataload(add(value.offset, offset)) }
    }

    function _u64(bytes calldata value, uint256 offset) private pure returns (uint64 result) {
        assembly ("memory-safe") { result := shr(192, calldataload(add(value.offset, offset))) }
    }

    function _word(bytes calldata value, uint256 offset) private pure returns (bytes32 result) {
        assembly ("memory-safe") { result := calldataload(add(value.offset, offset)) }
    }

    function _address(bytes calldata value, uint256 offset) private pure returns (address result) {
        assembly ("memory-safe") { result := shr(96, calldataload(add(value.offset, offset))) }
    }
}
