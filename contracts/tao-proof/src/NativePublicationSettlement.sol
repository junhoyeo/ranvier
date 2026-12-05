// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {TaoProofSettlement} from "./TaoProofSettlement.sol";
import {TaoProofStatement as S} from "./TaoProofStatement.sol";

/// Interface to the exact, code-pinned private-chain publication fixture.
/// This is not a vault and its deposits are not production custody.
interface INativePublicationRecords {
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
    function publication(bytes32 id) external view returns (Publication memory);
    function limit() external view returns (uint64);
    function window() external view returns (uint256);
    function vkey() external view returns (bytes32);
    function verifier() external view returns (address);
}

/// Value-free private-chain integration of the #123 statement checks and
/// #180 publication storage. Only submitPublication can advance the head.
/// The pinned source must be the audited, non-proxy fixture code: a codehash
/// alone does not establish that property. The fixture's immutable predecessor
/// limits it to genesis successors; it is not a reusable production inbox.
/// No v2 guest proof is currently available. This contract has no payout.
contract NativePublicationSettlement is TaoProofSettlement {
    // solc 0.8.30, Paris, via-IR, optimizer 200; see VersionControl.t.sol.
    bytes32 public constant VERIFIER_CODEHASH_498 = 0xaaf10f2e6718e4ed6bfb84b14a5f6f4fab73179c111d9c5fa06d48b271ab15cc;
    INativePublicationRecords public immutable publications;
    error PublicationInvalid();
    error LegacySubmissionDisabled();

    constructor(
        bytes32 instance_,
        bytes32 vkey_,
        bytes32 proofSystem_,
        bytes32 executionSpec_,
        bytes32 feePolicy_,
        address verifier_,
        bytes32 verifierCodehash_,
        address records_,
        bytes32 recordsCodehash_,
        bytes32 genesisRoot_,
        uint64 genesisVersion_
    )
        TaoProofSettlement(
            instance_,
            vkey_,
            proofSystem_,
            executionSpec_,
            feePolicy_,
            verifier_,
            verifierCodehash_,
            records_,
            recordsCodehash_,
            genesisRoot_,
            genesisVersion_
        )
    {
        if (proofSystem_ != sha256(abi.encodePacked("ranvier/proof-system/sp1-groth16/v6.1.0", bytes1(0)))) {
            revert WrongProofSystem();
        }
        // Fixed target-specific verifier, never a caller-selected codehash.
        if (verifier_.codehash != VERIFIER_CODEHASH_498) revert UnpinnedVerifier();
        publications = INativePublicationRecords(records_);
        if (publications.vkey() != vkey_ || publications.verifier() != verifier_) revert PublicationInvalid();
    }

    /// The inherited v1 entry point is deliberately disabled, including when
    /// called through the base interface. No optional publication precheck.
    function submit(S.Statement calldata, bytes calldata) external pure override {
        revert LegacySubmissionDisabled();
    }

    /// Exact v2 public values and, when accepted, the successor head preimage.
    function publicationValues(bytes32 id, S.Statement calldata s) public pure returns (bytes memory) {
        return bytes.concat(abi.encodePacked("ranvier/tao-proof/publication/v2", bytes1(0), id), S.encode(s));
    }

    function submitPublication(bytes32 id, S.Statement calldata s, bytes calldata proof) external {
        INativePublicationRecords.Publication memory p = publications.publication(id);
        uint64 oldCount = s.oldState.depositsCount;
        uint64 eligible = p.eligibleCount;
        uint64 cap = publications.limit();
        if (
            p.orderedInputs == bytes32(0) || p.orderedInputs != s.orderedInputs || p.inputCount != s.inputCount
                || p.predecessor != acceptedHead || p.predecessor != s.predecessor || p.epoch != s.epoch
                || p.mode != s.mode || p.mode != 0 || p.eligibleCount > p.visibleCount || oldCount > eligible
                || block.number < p.height || block.number - p.height > publications.window()
        ) revert PublicationInvalid();
        uint64 remaining = eligible - oldCount;
        uint64 target = oldCount + (remaining < cap ? remaining : cap);
        if (s.newState.depositsCount != target) revert PublicationInvalid();
        _admit(s);
        bytes memory publicValues = publicationValues(id, s);
        verifier.verifyProof(vkey, publicValues, proof);
        _advance(s, sha256(publicValues));
    }
}
