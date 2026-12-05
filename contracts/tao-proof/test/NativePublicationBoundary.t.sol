// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {NativePublicationFixture as Fixture} from "./NativePublicationFixture.sol";
import {TaoProofStatement as S} from "../src/TaoProofStatement.sol";

interface VmBoundary {
    function roll(uint256) external;
    function chainId(uint256) external;
    function warp(uint256) external;
    function deal(address, uint256) external;
    function prank(address) external;
    function etch(address, bytes calldata) external;
    function store(address, bytes32, bytes32) external;
}

// Simulated precompile controls, never evidence of Subtensor behavior.
contract FixtureMappingControl {
    function addressMapping(address) external pure returns (bytes32) {
        return bytes32(uint256(123));
    }
}

contract FixtureBalanceControl {
    uint256 private value;

    function getFreeBalance(bytes32) external view returns (uint256) {
        return value;
    }
}

contract NativePublicationBoundaryTest {
    VmBoundary constant vm = VmBoundary(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant DRIVER = 0xf24FF3a9CF04c71Dbc94D0b566f7A27B94566cac;
    bytes32 constant INSTANCE = bytes32(uint256(1));
    bytes32 constant HEAD = bytes32(uint256(2));
    bytes32 constant KEY = bytes32(uint256(3));
    bytes32 constant INPUT = bytes32(uint256(4));
    Fixture private fixture;

    function setUp() public {
        vm.etch(address(0x80c), address(new FixtureMappingControl()).code);
        vm.etch(address(0x80e), address(new FixtureBalanceControl()).code);
        vm.chainId(42);
        vm.roll(10);
        vm.warp(100);
        // This contract is merely a code-bearing constructor pin. No verifier
        // is called and no proof authority is tested or exercised.
        fixture = new Fixture(INSTANCE, HEAD, KEY, address(this), address(this).codehash, 7, 2, 5, 4);
        vm.deal(DRIVER, 10e9);
    }

    function deposit(uint256 amount) internal {
        vm.store(address(0x80e), bytes32(0), bytes32(amount));
        vm.prank(DRIVER);
        fixture.append{value: 1e9}(bytes32(uint256(5)));
    }

    function statement(uint64 end) internal view returns (S.Statement memory s) {
        s.instance = INSTANCE;
        s.vkey = KEY;
        s.predecessor = HEAD;
        s.epoch = 7;
        s.inputCount = 1;
        s.orderedInputs = INPUT;
        s.newState.depositsCount = end;
        (s.newState.depositsDigest, s.newState.depositsCumulative) = fixture.prefix(end);
    }

    function accepted(bytes32 id, S.Statement memory s) internal view returns (bool) {
        (bool ok,) = address(fixture).staticcall(abi.encodeCall(Fixture.precheck, (id, s)));
        return ok;
    }

    function testExactCutoffLaterDepositAndReplay() public {
        deposit(1); // record at block 10
        vm.roll(12); // maturity is 2, so cutoff equals deposit height
        bytes32 id = fixture.publish(INPUT, 1, HEAD, 7, 0);
        Fixture.Publication memory p = fixture.publication(id);
        require(p.cutoff == 10 && p.eligibleCount == 1 && p.visibleCount == 1);
        require(fixture.prefixHeight(1) == p.cutoff);
        S.Statement memory first = statement(1);
        require(accepted(id, first));
        // Identical context in the same block is an ID replay and must revert.
        (bool replay,) =
            address(fixture).call(abi.encodeCall(Fixture.publish, (INPUT, uint64(1), HEAD, uint64(7), uint8(0))));
        require(!replay);
        vm.roll(13);
        deposit(2);
        require(accepted(id, first));
        require(!accepted(id, statement(2)));
        require(fixture.publication(id).eligibleCount == 1);
    }
}
