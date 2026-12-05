// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;
import {LocalDepositPublication as L} from "../src/LocalDepositPublication.sol";
import {TaoProofStatement as S} from "../src/TaoProofStatement.sol";
import {SP1Verifier} from "../upstream/src/v6.0.0/SP1VerifierGroth16.sol";

interface VmLocal {
    function roll(uint256) external;
    function warp(uint256) external;
    function readFile(string calldata) external view returns (string memory);
    function parseBytes(string calldata) external pure returns (bytes memory);
}

contract LocalDepositPublicationTest {
    VmLocal constant vm = VmLocal(address(uint160(uint256(keccak256("hevm cheat code")))));
    L vault;
    bytes32 constant HEAD = bytes32(uint256(1));
    bytes32 constant INPUT = bytes32(uint256(2));
    bytes32 constant KEY = bytes32(uint256(6));
    bytes32 constant INSTANCE = bytes32(uint256(3));

    function setUp() public {
        vm.roll(10);
        vm.warp(100);
        address verifier = address(new SP1Verifier());
        vault = new L(INSTANCE, HEAD, KEY, verifier, verifier.codehash, 7, 2, 5, 4);
    }

    function append(uint64 amount) internal {
        vault.append(bytes32(uint256(4)), bytes32(uint256(5)), amount);
    }

    function statement(uint64 end) internal view returns (S.Statement memory s) {
        s.instance = INSTANCE;
        s.vkey = KEY;
        s.predecessor = HEAD;
        s.epoch = 7;
        s.inputCount = 1;
        s.orderedInputs = INPUT;
        s.newState.depositsCount = end;
        (s.newState.depositsDigest, s.newState.depositsCumulative) = vault.prefix(end);
    }

    function check(bytes32 id, S.Statement memory s) internal view returns (bool) {
        (bool ok,) = address(vault).staticcall(abi.encodeCall(L.precheck, (id, s)));
        return ok;
    }

    function testHistoricalPrefixAndStaleInputs() public {
        append(10);
        vm.roll(12);
        bytes32 id = vault.publish(INPUT, 1, HEAD, 7, 0);
        S.Statement memory s = statement(1);
        require(check(id, s));
        append(20);
        require(check(id, s));
        S.Statement memory x = statement(2);
        require(!check(id, x));
        x = statement(1);
        x.orderedInputs = bytes32(uint256(8));
        require(!check(id, x));
        x = statement(1);
        x.predecessor = bytes32(uint256(8));
        require(!check(id, x));
        x = statement(1);
        x.epoch = 8;
        require(!check(id, x));
        x = statement(1);
        x.mode = 1;
        require(!check(id, x));
        x = statement(1);
        x.inputCount = 2;
        require(!check(id, x));
        x = statement(1);
        x.vkey = bytes32(uint256(8));
        require(!check(id, x));
        x = statement(1);
        x.newState.depositsCumulative++;
        require(!check(id, x));
        x = statement(0);
        require(!check(id, x));
        // Real upstream verifier rejects an invalid proof; no mock positive path.
        (bool verified,) = address(vault).staticcall(abi.encodeCall(L.verify, (id, s, bytes(""))));
        require(!verified);
        vm.roll(18);
        require(!check(id, s));
    }

    function testCutoffAndReplay() public {
        append(10);
        vm.roll(11);
        bytes32 id = vault.publish(INPUT, 1, HEAD, 7, 0);
        require(!check(id, statement(1)));
        require(check(id, statement(0)));
        vm.roll(13);
        bytes32 newer = vault.publish(INPUT, 1, HEAD, 7, 0);
        require(id != newer);
        require(!check(id, statement(1)));
        require(check(newer, statement(1)));
        require(keccak256(vault.publicValues(id, statement(0))) != keccak256(vault.publicValues(newer, statement(0))));
    }

    /// A real, internally consistent publication, separate from codec-only vectors.
    function testPublicationContextAndHistoricalCutoff() public {
        append(10); // block 10: mature at publication
        vm.roll(11);
        append(20); // visible at publication, but not yet mature
        vm.roll(12);
        vm.warp(1234);
        bytes32 id = vault.publish(INPUT, 1, HEAD, 7, 0);
        L.Publication memory p = vault.publication(id);
        require(p.height == 12 && p.timestamp == 1234 && p.cutoff == 10 && p.visibleCount == 2);
        require(p.cutoff <= p.height && vault.prefixHeight(1) == 10 && vault.prefixHeight(2) == 11);
        require(p.orderedInputs == INPUT && p.inputCount == 1 && p.predecessor == HEAD && p.epoch == 7 && p.mode == 0);
        require(vault.publicationId(block.chainid, address(vault), INSTANCE, p) == id);
        S.Statement memory s = statement(1);
        require(check(id, s));
        require(!check(id, statement(2))); // visible does not imply mature
        p.cutoff = 11;
        bytes32 forgedId = vault.publicationId(block.chainid, address(vault), INSTANCE, p);
        require(!check(forgedId, statement(2))); // no caller-selected cutoff
        S.Statement memory x = statement(1);
        x.oldState.depositsCount = 1;
        x.oldState.depositsDigest = x.newState.depositsDigest;
        x.oldState.depositsCumulative = x.newState.depositsCumulative;
        x.newState.depositsCount = 0; // regressed end and stale old cursor
        require(!check(id, x));
        x = statement(1);
        x.oldState.depositsDigest = bytes32(uint256(123)); // wrong historical slot
        require(!check(id, x));
        x = statement(1);
        x.vkey = bytes32(uint256(7));
        require(!check(id, x));
        vm.roll(17); // inclusive window endpoint
        require(check(id, s));
        vm.roll(18);
        require(!check(id, s));
    }

    function testRustSolidityVectors() public view {
        L.Publication memory p = L.Publication(
            bytes32(uint256(type(uint256).max / 255 * 4)),
            bytes32(uint256(type(uint256).max / 255 * 6)),
            7,
            5,
            0,
            8,
            9,
            10,
            11
        );
        bytes32 result = vault.publicationId(42, address(7), bytes32(uint256(type(uint256).max / 255 * 3)), p);
        bytes memory expected = vm.parseBytes(vm.readFile("test/vectors/local-publication-id.hex"));
        require(keccak256(abi.encodePacked(result)) == keccak256(expected));
        S.Statement memory s;
        bytes memory values = vault.publicValues(result, s);
        require(keccak256(values) == keccak256(vm.parseBytes(vm.readFile("test/vectors/local-public-values.hex"))));
    }
}
