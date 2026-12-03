// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;
import {LocalDepositPublication as L} from "../src/LocalDepositPublication.sol";

interface VmLocal {
    function roll(uint256) external;
    function warp(uint256) external;
}

contract LocalDepositPublicationTest {
    VmLocal constant vm = VmLocal(address(uint160(uint256(keccak256("hevm cheat code")))));
    L vault;
    bytes32 constant HEAD = bytes32(uint256(1));
    bytes32 constant INPUT = bytes32(uint256(2));

    function setUp() public {
        vm.roll(10);
        vm.warp(100);
        vault = new L(bytes32(uint256(3)), HEAD, 7, 2, 5, 4);
    }

    function append(uint64 amount) internal {
        vault.append(bytes32(uint256(4)), bytes32(uint256(5)), amount);
    }

    function check(bytes32 id, bytes32 input, bytes32 head, uint64 epoch, uint64 end, bytes32 digest, uint128 total)
        internal
        view
        returns (bool)
    {
        (bool ok,) =
            address(vault)
                .staticcall(abi.encodeCall(L.precheck, (id, input, head, epoch, 0, bytes32(0), 0, end, digest, total)));
        return ok;
    }

    function testHistoricalPrefixAndStaleInputs() public {
        append(10);
        vm.roll(12);
        bytes32 id = vault.publish(INPUT, HEAD, 7);
        (bytes32 d, uint128 t) = vault.prefix(1);
        require(check(id, INPUT, HEAD, 7, 1, d, t));
        append(20); // same publication block, after publication
        require(check(id, INPUT, HEAD, 7, 1, d, t));
        (bytes32 d2, uint128 t2) = vault.prefix(2);
        require(!check(id, INPUT, HEAD, 7, 2, d2, t2));
        require(!check(id, bytes32(uint256(8)), HEAD, 7, 1, d, t));
        require(!check(id, INPUT, bytes32(uint256(8)), 7, 1, d, t));
        require(!check(id, INPUT, HEAD, 8, 1, d, t));
        require(!check(id, INPUT, HEAD, 7, 1, d, t + 1));
        require(!check(id, INPUT, HEAD, 7, 0, 0, 0));
        vm.roll(18);
        require(!check(id, INPUT, HEAD, 7, 1, d, t));
    }

    function testCutoffAndEnvelope() public {
        append(10);
        vm.roll(11);
        bytes32 id = vault.publish(INPUT, HEAD, 7);
        (bytes32 d, uint128 t) = vault.prefix(1);
        require(!check(id, INPUT, HEAD, 7, 1, d, t));
        require(check(id, INPUT, HEAD, 7, 0, 0, 0));
        bytes memory statement = new bytes(808);
        bytes memory a = vault.publicValues(id, statement);
        vm.roll(13);
        bytes32 newer = vault.publish(INPUT, HEAD, 7);
        require(keccak256(a) != keccak256(vault.publicValues(newer, statement)));
        require(!check(id, bytes32(uint256(9)), HEAD, 7, 0, 0, 0));
    }
}
