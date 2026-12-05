// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {NativePublicationSettlement as Settlement} from "../src/NativePublicationSettlement.sol";
import {TaoProofSettlement} from "../src/TaoProofSettlement.sol";
import {TaoProofStatement as S} from "../src/TaoProofStatement.sol";
import {NativePublicationFixture as Fixture} from "./NativePublicationFixture.sol";
import {FixtureMappingControl, FixtureBalanceControl} from "./NativePublicationBoundary.t.sol";
import {SP1Verifier} from "../upstream/src/v6.1.0-498/SP1VerifierGroth16.sol";
import {SP1Verifier as StockV61} from "../upstream/src/v6.1.0/SP1VerifierGroth16.sol";
import {SP1Verifier as V60} from "../upstream/src/v6.0.0/SP1VerifierGroth16.sol";

interface VmNativeSettlement {
    function roll(uint256) external;
    function chainId(uint256) external;
    function etch(address, bytes calldata) external;
    function deal(address, uint256) external;
    function prank(address) external;
    function store(address, bytes32, bytes32) external;
    function expectRevert(bytes4) external;
    function expectRevert() external;
}

contract NativePublicationSettlementTest {
    VmNativeSettlement constant vm = VmNativeSettlement(address(uint160(uint256(keccak256("hevm cheat code")))));
    Fixture fixture;
    Settlement settlement;
    bytes32 constant INSTANCE = bytes32(uint256(1));
    bytes32 constant KEY = bytes32(uint256(2));
    bytes32 constant INPUT = bytes32(uint256(3));
    bytes32 id;

    function proofSystemV61() internal pure returns (bytes32) {
        return sha256(abi.encodePacked("ranvier/proof-system/sp1-groth16/v6.1.0", bytes1(0)));
    }

    function setUp() public {
        vm.etch(address(0x80c), address(new FixtureMappingControl()).code);
        vm.etch(address(0x80e), address(new FixtureBalanceControl()).code);
        vm.chainId(42);
        vm.roll(10);
        SP1Verifier verifier = new SP1Verifier();
        fixture = new Fixture(INSTANCE, 0, KEY, address(verifier), address(verifier).codehash, 0, 2, 5, 4);
        settlement = new Settlement(
            INSTANCE,
            KEY,
            proofSystemV61(),
            bytes32(uint256(4)),
            bytes32(uint256(5)),
            address(verifier),
            address(verifier).codehash,
            address(fixture),
            address(fixture).codehash,
            bytes32(uint256(6)),
            0
        );
        id = fixture.publish(INPUT, 1, 0, 0, 0);
    }

    function statement() internal pure returns (S.Statement memory s) {
        s.instance = INSTANCE;
        s.vkey = KEY;
        s.proofSystem = proofSystemV61();
        s.executionSpec = bytes32(uint256(4));
        s.feePolicy = bytes32(uint256(5));
        s.height = 1;
        s.inputCount = 1;
        s.orderedInputs = INPUT;
        s.preStateRoot = bytes32(uint256(6));
        s.postStateRoot = bytes32(uint256(7));
        s.taoEffects = S.taoEffects(s);
    }

    function testNoLegacyBypassOrMissingPublication() public {
        S.Statement memory s = statement();
        vm.expectRevert(Settlement.LegacySubmissionDisabled.selector);
        TaoProofSettlement(address(settlement)).submit(s, "");
        vm.expectRevert(Settlement.PublicationInvalid.selector);
        settlement.submitPublication(bytes32(uint256(99)), s, "");
        require(settlement.acceptedHeight() == 0);
    }

    function testWrongPrefixAndPublicationContext() public {
        S.Statement memory s = statement();
        s.newState.depositsCount = 1;
        vm.expectRevert(Settlement.PublicationInvalid.selector);
        settlement.submitPublication(id, s, "");
        s = statement();
        s.orderedInputs = bytes32(uint256(8));
        vm.expectRevert(Settlement.PublicationInvalid.selector);
        settlement.submitPublication(id, s, "");
        s = statement();
        s.predecessor = bytes32(uint256(8));
        vm.expectRevert(Settlement.PublicationInvalid.selector);
        settlement.submitPublication(id, s, "");
        s = statement();
        s.vkey = bytes32(uint256(8));
        vm.expectRevert(TaoProofSettlement.WrongProgram.selector);
        settlement.submitPublication(id, s, "");
        require(settlement.acceptedHeight() == 0);
    }

    function testDistinctPublicationsProduceDistinctSuccessorHeadPreimages() public {
        S.Statement memory s = statement();
        vm.roll(11);
        bytes32 other = fixture.publish(INPUT, 1, 0, 0, 0);
        require(other != id);
        bytes memory first = settlement.publicationValues(id, s);
        bytes memory second = settlement.publicationValues(other, s);
        require(sha256(first) != sha256(second));
        require(sha256(first) != S.digest(s));
    }

    function testRejectsWrongSourceCodeAndInstance() public {
        address verifier = address(settlement.verifier());
        bytes32 verifierHash = verifier.codehash;
        bytes32 sourceHash = address(fixture).codehash;
        bytes32 proofSystem = proofSystemV61();
        V60 oldVerifier = new V60();
        address wrongVerifier = address(oldVerifier);
        bytes32 wrongVerifierHash = wrongVerifier.codehash;
        vm.expectRevert(TaoProofSettlement.UnpinnedVerifier.selector);
        new Settlement(
            INSTANCE,
            KEY,
            proofSystem,
            bytes32(uint256(4)),
            bytes32(uint256(5)),
            wrongVerifier,
            wrongVerifierHash,
            address(fixture),
            sourceHash,
            bytes32(uint256(6)),
            0
        );
        StockV61 stock = new StockV61();
        vm.expectRevert(TaoProofSettlement.UnpinnedVerifier.selector);
        new Settlement(
            INSTANCE, KEY, proofSystem, bytes32(uint256(4)), bytes32(uint256(5)),
            address(stock), address(stock).codehash, address(fixture), sourceHash, bytes32(uint256(6)), 0
        );
        bytes32 v60Tag = S.sp1Groth16V6();
        vm.expectRevert(TaoProofSettlement.WrongProofSystem.selector);
        new Settlement(
            INSTANCE,
            KEY,
            v60Tag,
            bytes32(uint256(4)),
            bytes32(uint256(5)),
            verifier,
            verifierHash,
            address(fixture),
            sourceHash,
            bytes32(uint256(6)),
            0
        );
        vm.expectRevert(TaoProofSettlement.UnpinnedRecords.selector);
        new Settlement(
            INSTANCE,
            KEY,
            proofSystem,
            bytes32(uint256(4)),
            bytes32(uint256(5)),
            verifier,
            verifierHash,
            address(fixture),
            bytes32(uint256(9)),
            bytes32(uint256(6)),
            0
        );
        vm.expectRevert(TaoProofSettlement.WrongRecordsInstance.selector);
        new Settlement(
            bytes32(uint256(9)),
            KEY,
            proofSystem,
            bytes32(uint256(4)),
            bytes32(uint256(5)),
            verifier,
            verifierHash,
            address(fixture),
            sourceHash,
            bytes32(uint256(6)),
            0
        );
    }

    function testPinnedSourceAndMaturePrefix() public {
        require(settlement.VERIFIER_CODEHASH_498() == keccak256(type(SP1Verifier).runtimeCode));
        require(address(settlement.publications()) == address(fixture));
        require(address(settlement.depositRecords()) == address(fixture));
        require(fixture.instance() == settlement.instance());
        require(fixture.vkey() == settlement.vkey());
        require(address(fixture.verifier()) == address(settlement.verifier()));
        address driver = 0xf24FF3a9CF04c71Dbc94D0b566f7A27B94566cac;
        vm.deal(driver, 2e9);
        vm.store(address(0x80e), bytes32(0), bytes32(uint256(1)));
        vm.prank(driver);
        fixture.append{value: 1e9}(bytes32(uint256(10)));
        vm.roll(12);
        bytes32 mature = fixture.publish(INPUT, 1, 0, 0, 0);
        S.Statement memory s = statement();
        vm.expectRevert(Settlement.PublicationInvalid.selector);
        settlement.submitPublication(mature, s, ""); // omission
        s.newState.depositsCount = 1;
        (s.newState.depositsDigest, s.newState.depositsCumulative) = fixture.prefix(1);
        s.newState.supply = 1;
        s.taoEffects = S.taoEffects(s);
        vm.expectRevert(); // real verifier rejects empty proof after prefix admission
        settlement.submitPublication(mature, s, "");
        s.newState.depositsDigest = bytes32(uint256(9));
        s.taoEffects = S.taoEffects(s);
        vm.expectRevert(TaoProofSettlement.DepositRecordMismatch.selector);
        settlement.submitPublication(mature, s, "");
        require(settlement.acceptedHeight() == 0);
    }

    function testActualVerifierRejectsEmptyProofAndExpiredPublication() public {
        S.Statement memory s = statement();
        // Compare the exact revert to a direct call, proving the admission path
        // reached the real verifier with the publication-bound public values.
        bytes memory values =
            bytes.concat(abi.encodePacked("ranvier/tao-proof/publication/v2", bytes1(0), id), S.encode(s));
        (bool directOk, bytes memory directError) = address(settlement.verifier())
            .staticcall(abi.encodeWithSignature("verifyProof(bytes32,bytes,bytes)", KEY, values, bytes("")));
        (bool admitted, bytes memory errorData) =
            address(settlement).call(abi.encodeCall(Settlement.submitPublication, (id, s, bytes(""))));
        require(!directOk && !admitted && keccak256(directError) == keccak256(errorData));
        require(settlement.acceptedHeight() == 0);
        vm.roll(16);
        vm.expectRevert(Settlement.PublicationInvalid.selector);
        settlement.submitPublication(id, s, "");
        require(settlement.acceptedHeight() == 0);
    }
}
