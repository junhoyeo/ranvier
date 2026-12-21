// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

/// @notice An operator-posted mirror of a disposable Move test-credit ledger.
/// @dev This is intentionally neither an escrow nor a token contract. It only
/// records the state transitions supplied by its operator on local Anvil.
contract LocalTestMarket {
    uint256 private constant ANVIL_CHAIN_ID = 31_337;
    address private constant MAKER_SEED_OWNER = 0x0101010101010101010101010101010101010101;

    error InvalidChain();
    error Unauthorized();
    error InvalidEvent();
    error InvalidParent();
    error InvalidRoot();
    error DuplicateMoveHash();
    error InvalidPreBalance();
    error InvalidAction();
    error InvalidTransition();
    error InvalidMakerSeed();

    struct Balance {
        uint64 usdc;
        uint64 btc;
    }

    bytes32 public instance;
    bytes32 public headRoot;
    uint64 public headVersion;
    address public immutable operator;

    mapping(address => Balance) public balances;
    mapping(uint64 => bytes32) public transactions;

    mapping(bytes32 => bool) private recordedMoveHashes;
    uint64 private lastEventId;

    event ActionRecorded(
        uint64 indexed eventId,
        bytes32 indexed moveHash,
        address indexed owner,
        uint8 action,
        bool accepted,
        bytes32 preRoot,
        bytes32 postRoot,
        uint64 version,
        uint64 usdc,
        uint64 btc
    );

    constructor(bytes32 instance_, bytes32 genesisRoot_, uint64 genesisVersion_) {
        if (block.chainid != ANVIL_CHAIN_ID) revert InvalidChain();
        instance = instance_;
        headRoot = genesisRoot_;
        headVersion = genesisVersion_;
        operator = msg.sender;
    }

    function record(
        uint64 eventId,
        uint64 parentVersion,
        bytes32 preRoot,
        bytes32 postRoot,
        bytes32 moveHash,
        address owner,
        uint8 action,
        bool accepted,
        uint64 beforeUsdc,
        uint64 beforeBtc,
        uint64 afterUsdc,
        uint64 afterBtc
    ) external {
        if (msg.sender != operator) revert Unauthorized();
        if (eventId != lastEventId + 1 || moveHash == bytes32(0) || owner == address(0)) revert InvalidEvent();
        if (parentVersion != headVersion) revert InvalidParent();
        if (preRoot != headRoot) revert InvalidRoot();
        if (recordedMoveHashes[moveHash]) revert DuplicateMoveHash();

        Balance memory previous = balances[owner];
        if (previous.usdc != beforeUsdc || previous.btc != beforeBtc) revert InvalidPreBalance();

        if (action == 7) {
            _checkMakerSeed(eventId, owner, accepted, beforeUsdc, beforeBtc, afterUsdc, afterBtc);
        } else {
            _checkTransition(action, accepted, beforeUsdc, beforeBtc, afterUsdc, afterBtc);
        }

        transactions[eventId] = moveHash;
        recordedMoveHashes[moveHash] = true;
        lastEventId = eventId;
        balances[owner] = Balance({usdc: afterUsdc, btc: afterBtc});
        headRoot = postRoot;
        ++headVersion;

        emit ActionRecorded(
            eventId, moveHash, owner, action, accepted, preRoot, postRoot, headVersion, afterUsdc, afterBtc
        );
    }

    function _checkMakerSeed(
        uint64 eventId,
        address owner,
        bool accepted,
        uint64 beforeUsdc,
        uint64 beforeBtc,
        uint64 afterUsdc,
        uint64 afterBtc
    ) private pure {
        if (
            eventId != 1 || owner != MAKER_SEED_OWNER || !accepted || beforeUsdc != 0 || beforeBtc != 0
                || afterUsdc != 0 || afterBtc != 0
        ) revert InvalidMakerSeed();
    }

    function _checkTransition(
        uint8 action,
        bool accepted,
        uint64 beforeUsdc,
        uint64 beforeBtc,
        uint64 afterUsdc,
        uint64 afterBtc
    ) private pure {
        if (action < 1 || action > 6) revert InvalidAction();
        if (!accepted) {
            if (afterUsdc != beforeUsdc || afterBtc != beforeBtc) revert InvalidTransition();
            return;
        }
        if (action == 6) revert InvalidTransition();
        if (action == 1) {
            if (afterUsdc < beforeUsdc || afterBtc < beforeBtc || (afterUsdc == beforeUsdc && afterBtc == beforeBtc)) {
                revert InvalidTransition();
            }
            return;
        }
        if (action == 2 || action == 3) {
            if (afterUsdc != beforeUsdc || afterBtc != beforeBtc) revert InvalidTransition();
            return;
        }
        if (action == 4) {
            if (afterUsdc >= beforeUsdc || afterBtc <= beforeBtc) revert InvalidTransition();
            return;
        }
        if (afterUsdc > beforeUsdc || afterBtc > beforeBtc || (afterUsdc == beforeUsdc && afterBtc == beforeBtc)) {
            revert InvalidTransition();
        }
    }
}
