// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

interface Mapping498 {
    function addressMapping(address) external view returns (bytes32);
}

interface Balance498 {
    function getFreeBalance(bytes32) external view returns (uint256);
}

/// Isolate the intentionally unguarded precision measurement from all booked TAO.
contract ValueProbe {
    uint256 public observedValue;

    function probe() external payable {
        observedValue = msg.value;
    }
}

/// Runtime qualification only. No proof verifier, L2 supply, public intake or admin withdrawal.
contract TaoFixture {
    address private constant DRIVER = 0xf24FF3a9CF04c71Dbc94D0b566f7A27B94566cac;
    // A separate disposable H160 so payout deltas exclude the driver's transaction fee.
    address payable public constant RECIPIENT = payable(address(0xbeef));
    uint256 private constant WEI_PER_RAO = 1e9;
    ValueProbe public immutable PROBE;
    uint64[] public deposits;
    uint256 public nextReturn;
    uint256 public book;
    error InexactValue();
    error AfterExactReturn();

    constructor(bytes32 genesis) {
        require(block.chainid == 42 && block.number == 1 && msg.sender == DRIVER);
        require(genesis != 0 && blockhash(0) == genesis);
        PROBE = new ValueProbe();
    }

    function free(address account) internal view returns (uint256) {
        bytes32 cold = Mapping498(address(0x80c)).addressMapping(account);
        return Balance498(address(0x80e)).getFreeBalance(cold);
    }

    function count() external view returns (uint256) {
        return deposits.length;
    }

    function enqueue() external payable {
        require(msg.sender == DRIVER);
        if (msg.value == 0 || msg.value % WEI_PER_RAO != 0) revert InexactValue();
        uint256 rao = msg.value / WEI_PER_RAO;
        require(rao <= type(uint64).max);
        book += rao;
        require(free(address(this)) >= book);
        // The checked upper bound above makes this conversion exact.
        // forge-lint: disable-next-line(unsafe-typecast)
        deposits.push(uint64(rao));
    }

    function rollbackTestOnly(uint256 index) external {
        this.returnTestOnly(index);
        revert AfterExactReturn();
    }

    /// Return only recorded principal. No L2 claim, recipient override or caller reward.
    function returnTestOnly(uint256 index) external {
        require(index == nextReturn && index < deposits.length);
        uint64 rao = deposits[index];
        uint256 value = uint256(rao) * WEI_PER_RAO;
        uint256 balance = free(address(this));
        uint256 recipient = free(RECIPIENT);
        require(balance >= book);
        ++nextReturn;
        book -= rao;
        (bool ok,) = RECIPIENT.call{value: value}("");
        require(ok && free(address(this)) + rao == balance && free(RECIPIENT) == recipient + rao);
    }
}
