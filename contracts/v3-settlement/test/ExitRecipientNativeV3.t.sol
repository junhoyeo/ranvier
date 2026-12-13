// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {AggregateAdmissionV3} from "../src/AggregateAdmissionV3.sol";
import {AggregateComposerV3} from "../src/AggregateComposerV3.sol";
import {AggregateNativeJmtVaultV3} from "../src/AggregateNativeJmtVaultV3.sol";
import {ExitPolicyV3} from "../src/ExitPolicyV3.sol";
import {TaoExitProfileV3} from "../src/TaoExitProfileV3.sol";
import {ITaoExitResolverV3, TaoExitResolverV3} from "../src/TaoExitResolverV3.sol";
import {AptosSparseMerkle as JMT} from "aptos-jmt/src/AptosSparseMerkle.sol";
import {ExitRecipient} from "aptos-jmt/src/ExitRecipient.sol";
import {TaoExitBalance as B} from "aptos-jmt/src/TaoExitBalance.sol";
import {TaoProofStatement as S} from "tao-proof/src/TaoProofStatement.sol";

interface Vm {
    function chainId(uint256) external;
    function deal(address, uint256) external;
    function etch(address, bytes calldata) external;
    function parseJsonBool(string calldata, string calldata) external pure returns (bool);
    function parseJsonBytes(string calldata, string calldata) external pure returns (bytes memory);
    function parseJsonBytes32(string calldata, string calldata) external pure returns (bytes32);
    function parseJsonBytes32Array(string calldata, string calldata) external pure returns (bytes32[] memory);
    function parseJsonString(string calldata, string calldata) external pure returns (string memory);
    function parseJsonUint(string calldata, string calldata) external pure returns (uint256);
    function parseUint(string calldata) external pure returns (uint256);
    function readFile(string calldata) external view returns (string memory);
    function roll(uint256) external;
}

/// Test-only model of the spec-498 FIPS SHA3-256 precompile at 0x400. It is a
/// plain Keccak-f[1600] sponge (rate 136, domain byte 0x06) and answers every
/// call with the real digest of the call data. Unlike a table of mocked
/// responses, a changed input yields a different digest, so a negative control
/// fails for the reason it names. It is not the target runtime precompile.
contract Sha3Model {
    bytes private constant RNDC =
        hex"00000000000000010000000000008082800000000000808a8000000080008000000000000000808b000000008000000180000000800080818000000000008009000000000000008a00000000000000880000000080008009000000008000000a000000008000808b800000000000008b8000000000008089800000000000800380000000000080028000000000000080000000000000800a800000008000000a8000000080008081800000000000808000000000800000018000000080008008";
    bytes private constant ROTC = hex"0103060a0f151c242d37020e1b293808192b3e12273d142c";
    bytes private constant PILN = hex"0a070b1112030510081518040f17130d0c02140e16090601";

    fallback(bytes calldata input) external returns (bytes memory) {
        return abi.encodePacked(digest(input));
    }

    function digest(bytes memory data) public pure returns (bytes32 out) {
        uint256[25] memory st;
        uint256 offset;
        while (data.length - offset >= 136) {
            _absorb(st, data, offset);
            _keccakf(st);
            offset += 136;
        }
        bytes memory last = new bytes(136);
        uint256 rest = data.length - offset;
        for (uint256 i; i < rest; ++i) {
            last[i] = data[offset + i];
        }
        last[rest] = bytes1(uint8(last[rest]) ^ 0x06);
        last[135] = bytes1(uint8(last[135]) ^ 0x80);
        _absorb(st, last, 0);
        _keccakf(st);
        bytes memory result = new bytes(32);
        for (uint256 i; i < 4; ++i) {
            for (uint256 b; b < 8; ++b) {
                result[8 * i + b] = bytes1(uint8(st[i] >> (8 * b)));
            }
        }
        out = abi.decode(result, (bytes32));
    }

    function _absorb(uint256[25] memory st, bytes memory data, uint256 offset) private pure {
        for (uint256 i; i < 17; ++i) {
            uint256 lane;
            for (uint256 b; b < 8; ++b) {
                lane |= uint256(uint8(data[offset + 8 * i + b])) << (8 * b);
            }
            st[i] ^= lane;
        }
    }

    function _keccakf(uint256[25] memory st) private pure {
        uint256[5] memory bc;
        bytes memory rndc = RNDC;
        for (uint256 r; r < 24; ++r) {
            _theta(st, bc);
            _rhoPi(st);
            _chi(st, bc);
            uint256 roundConstant;
            assembly {
                roundConstant := shr(192, mload(add(add(rndc, 32), mul(r, 8))))
            }
            st[0] ^= roundConstant;
        }
    }

    function _theta(uint256[25] memory st, uint256[5] memory bc) private pure {
        assembly {
            let stp := st
            let bcp := bc
            for { let i := 0 } lt(i, 5) { i := add(i, 1) } {
                let o := add(stp, shl(5, i))
                mstore(
                    add(bcp, shl(5, i)),
                    xor(
                        xor(xor(xor(mload(o), mload(add(o, 160))), mload(add(o, 320))), mload(add(o, 480))),
                        mload(add(o, 640))
                    )
                )
            }
            for { let i := 0 } lt(i, 5) { i := add(i, 1) } {
                let next := mload(add(bcp, shl(5, mod(add(i, 1), 5))))
                let d :=
                    xor(
                        mload(add(bcp, shl(5, mod(add(i, 4), 5)))),
                        and(or(shl(1, next), shr(63, next)), 0xffffffffffffffff)
                    )
                for { let j := 0 } lt(j, 25) { j := add(j, 5) } {
                    let p := add(stp, shl(5, add(j, i)))
                    mstore(p, xor(mload(p), d))
                }
            }
        }
    }

    function _rhoPi(uint256[25] memory st) private pure {
        bytes memory rotc = ROTC;
        bytes memory piln = PILN;
        assembly {
            let stp := st
            let carry := mload(add(stp, 32))
            for { let i := 0 } lt(i, 24) { i := add(i, 1) } {
                let jp := add(stp, shl(5, byte(0, mload(add(add(piln, 32), i)))))
                let held := mload(jp)
                let n := byte(0, mload(add(add(rotc, 32), i)))
                mstore(jp, and(or(shl(n, carry), shr(sub(64, n), carry)), 0xffffffffffffffff))
                carry := held
            }
        }
    }

    function _chi(uint256[25] memory st, uint256[5] memory bc) private pure {
        assembly {
            let stp := st
            let bcp := bc
            for { let j := 0 } lt(j, 25) { j := add(j, 5) } {
                for { let i := 0 } lt(i, 5) { i := add(i, 1) } {
                    mstore(add(bcp, shl(5, i)), mload(add(stp, shl(5, add(j, i)))))
                }
                for { let i := 0 } lt(i, 5) { i := add(i, 1) } {
                    let p := add(stp, shl(5, add(j, i)))
                    let n1 := mload(add(bcp, shl(5, mod(add(i, 1), 5))))
                    let n2 := mload(add(bcp, shl(5, mod(add(i, 2), 5))))
                    mstore(p, xor(mload(p), and(and(not(n1), 0xffffffffffffffff), n2)))
                }
            }
        }
    }
}

contract VerifierStub {
    function verifyProof(bytes32, bytes calldata, bytes calldata) external pure {}
}

/// External entry for the library the escape resolver calls, so a revert can be
/// inspected.
contract RecipientConsumer {
    function prove(bytes32 root, bytes32 owner, bytes memory persisted, JMT.Proof memory proof)
        external
        view
        returns (bytes32)
    {
        return ExitRecipient.prove(root, owner, persisted, proof);
    }
}

/// FIPS 202 known answers for the model, including the 136-byte rate edges, and
/// the same answers through the call interface the library uses at 0x400.
contract Sha3ModelTest {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function setUp() public {
        VM.etch(address(0x400), address(new Sha3Model()).code);
    }

    function testSha3ModelKnownAnswers() public {
        Sha3Model m = new Sha3Model();
        require(m.digest("") == 0xa7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a, "empty");
        require(m.digest("abc") == 0x3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532, "abc");
        uint16[12] memory sizes = [0, 1, 32, 64, 135, 136, 137, 271, 272, 273, 1000, 4097];
        bytes32[12] memory expected = [
            bytes32(0xa7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a),
            0x5d53469f20fef4f8eab52b88044ede69c77a6a68a60728609fc4a65ff531e7d0,
            0x050a48733bd5c2756ba95c5828cc83ee16fabcd3c086885b7744f84a0f9e0d94,
            0xc8ad478f4e1dd9d47dfc3b985708d92db1f8db48fe9cddd459e63c321f490402,
            0xfded8fd9d6551c601eeb3b7c6bc5e5cfd8aad1d015b7e9aaa9c9b9475231d5e2,
            0xcf3ccff92480a29160c2d38317c430e14749bfee1788106957dfe73f8c4930e5,
            0xce9d7dc90913ee5d92745019479a5352c6d6279bef18ed07dc0a83ee8084daca,
            0x0153fcdb6825d836b10835ccb3999dc1d8b68492f77e7e38afa31f8e244bd7af,
            0xb7ccd55b6c2c3fa144c9e0624059294975a348b02f321abe289701d3012f7794,
            0x4827800416bd25b01f53360454943ef688112eaee40422929a59af596a2c0be7,
            0x48e66a01861d0eadaacdb7a6ae7db6b9ac79242ecced4154a9fbb33c4e3cc571,
            0xc1743d3e79e9a1516251b027c4210f8b592630bfc9456d4ce36b17e9908bf8fa
        ];
        for (uint256 k; k < sizes.length; ++k) {
            bytes memory data = new bytes(sizes[k]);
            for (uint256 i; i < data.length; ++i) {
                data[i] = bytes1(uint8(i % 251));
            }
            require(m.digest(data) == expected[k], "FIPS 202 vector");
            (bool ok, bytes memory ret) = address(0x400).staticcall(data);
            require(ok && ret.length == 32 && abi.decode(ret, (bytes32)) == expected[k], "etched precompile");
        }
    }
}

/// Exit witnesses exported by `tools/v3-integration-native/tests/v3_exit_recipient_native.rs`:
/// signed registrations executed on the real candidate genesis through the
/// production v3 transition, then opened with Aptos sparse Merkle proofs at three
/// roots that test names (`funded`, `frozen`, `changed`).
///
/// Each root is a snapshot SUPPLIED to `resolve`. No vault accepts, freezes or
/// pays anything here: there is no `escaped` state, no `claimEscape`, no nullifier
/// and no transfer. The resolver is the one the real concrete vault constructor
/// deploys with the candidate's genesis root, version and spec pins, but the vault
/// is built with a `VerifierStub` (no proof is checked) and a dummy child key.
/// SHA3 comes from the `Sha3Model` above, not from the target runtime. The exit
/// policy bytes are the fixture's, taken from the committed profile.
contract ExitRecipientNativeV3Test {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    string private constant FIXTURE = "./test/fixtures/exit-recipient-native-cbc24b90.json";
    bytes32 private constant KEY_SEED = 0x14715f27d7ab9aad7041a4809fbb1dc5bcd80e0c5ee58c18469f1fde7bd347e4;
    bytes32 private constant VALUE_SEED = 0xf23de2fd4cb9705bff983c28e48638d29707ad5e0fc73d5db94b50dfd36dbcfa;
    bytes32 private constant LEAF_SEED = 0x9df5ce426e6c3cc7a648886c12b661d7d87cba44ce9b7c3b8579bac5b8e8519b;
    bytes32 private constant TEN = bytes32(uint256(10));

    struct Claim {
        bytes32 root;
        bytes32 account;
        bool registered;
        bytes32 recipient;
        uint64 amount;
        B.Witness balance;
        bytes persisted;
        JMT.Proof recipientProof;
    }

    event log_named_uint(string key, uint256 val);

    string private json;
    bytes private policy;
    AggregateNativeJmtVaultV3 private vault;
    ITaoExitResolverV3 private resolver;
    RecipientConsumer private consumer;

    function setUp() public {
        VM.chainId(42);
        VM.roll(100);
        VM.etch(address(0x400), address(new Sha3Model()).code);
        json = VM.readFile(FIXTURE);
        policy = VM.parseJsonBytes(json, ".genesis.exit_policy_bcs");
        VerifierStub verifier = new VerifierStub();
        AggregateComposerV3 composer = new AggregateComposerV3();
        uint32[8] memory childVk;
        childVk[0] = 1;
        VM.deal(address(this), 100 ether);
        vault = new AggregateNativeJmtVaultV3{value: 1e9}(
            AggregateAdmissionV3.QueueConfig(1, 1, 1, 1, 100, 100, 10, 100, 100, 1, 16),
            2,
            100,
            1,
            1000,
            VM.parseJsonBytes32(json, ".genesis.root"),
            uint64(VM.parseJsonUint(json, ".genesis.version")),
            VM.parseJsonBytes32(json, ".genesis.full_spec_sha3"),
            policy,
            address(verifier),
            address(verifier).codehash,
            bytes32(uint256(4)),
            childVk,
            address(composer),
            address(composer).codehash,
            2,
            1
        );
        resolver = vault.EXIT_RESOLVER();
        consumer = new RecipientConsumer();
    }

    // ---------------------------------------------------------------- fixture

    function _p(string memory a, string memory b) private pure returns (string memory) {
        return string.concat(a, ".", b);
    }

    function _proof(string memory at) private view returns (JMT.Proof memory p) {
        p.hasLeaf = VM.parseJsonBool(json, _p(at, "hasLeaf"));
        p.leafKey = VM.parseJsonBytes32(json, _p(at, "leafKey"));
        p.leafValueHash = VM.parseJsonBytes32(json, _p(at, "leafValueHash"));
        p.siblings = VM.parseJsonBytes32Array(json, _p(at, "siblings"));
    }

    function _row(string memory at) private view returns (B.Row memory r) {
        r.exists = VM.parseJsonBool(json, _p(at, "exists"));
        r.value = VM.parseJsonBytes(json, _p(at, "value"));
        r.proof = _proof(_p(at, "proof"));
    }

    function _claim(string memory label) private view returns (Claim memory c) {
        string memory at = string.concat(".claims.", label);
        c.root =
            VM.parseJsonBytes32(json, string.concat(".points.", VM.parseJsonString(json, _p(at, "point")), ".root"));
        c.account = VM.parseJsonBytes32(json, _p(at, "account"));
        c.registered = VM.parseJsonBool(json, _p(at, "expect.registered"));
        c.amount = uint64(VM.parseJsonUint(json, _p(at, "expect.amount")));
        if (c.registered) c.recipient = VM.parseJsonBytes32(json, _p(at, "expect.recipient"));
        string memory rows = _p(at, "rows");
        c.balance.legacy = _row(_p(rows, "legacy"));
        c.balance.conversion = _row(_p(rows, "conversion"));
        c.balance.pairing = _row(_p(rows, "pairing"));
        c.balance.primary = _row(_p(rows, "primary"));
        c.balance.metadata = _row(_p(rows, "metadata"));
        c.persisted = VM.parseJsonBytes(json, _p(rows, "recipient.value"));
        c.recipientProof = _proof(_p(rows, "recipient.proof"));
    }

    function _witness(Claim memory balances, Claim memory recipient) private pure returns (bytes memory) {
        return abi.encode(balances.balance, recipient.persisted, recipient.recipientProof);
    }

    function _resolve(bytes32 root, bytes32 account, bytes memory witness)
        private
        view
        returns (bool ok, bytes memory ret)
    {
        (ok, ret) = address(resolver).staticcall(abi.encodeCall(resolver.resolve, (root, account, witness)));
    }

    function _accepts(Claim memory c) private view {
        (bool ok, bytes memory ret) = _resolve(c.root, c.account, _witness(c, c));
        require(ok, "resolver rejected a genuine claim");
        (bytes32 recipient, uint64 amount) = abi.decode(ret, (bytes32, uint64));
        require(c.registered && recipient == c.recipient && amount == c.amount, "wrong recipient or amount");
    }

    function _rejects(bytes32 root, bytes32 account, bytes memory witness, bytes4 selector, string memory why)
        private
        view
    {
        (bool ok, bytes memory ret) = _resolve(root, account, witness);
        require(!ok, string.concat("accepted: ", why));
        require(bytes4(ret) == selector, string.concat("rejected for another reason: ", why));
    }

    // ----------------------------------------------------------------- the model

    // ------------------------------------------------- real rows, real resolver

    /// The expected profile hash is built from the fixture's root, spec hash and
    /// exit policy (the committed profile's), not from values read back from the
    /// vault. The limits asserted are the provisional policy's.
    function testResolverIsTheConcreteVaultResolverPinnedToTheCandidateGenesis() public view {
        bytes32 root = VM.parseJsonBytes32(json, ".genesis.root");
        require(root == bytes32(0xcbc24b9062540a17021e7d186acdf86ef3197b8669f950b57294f9022eb474e9), "genesis root");
        bytes32 policyHash = ExitPolicyV3.policyHash(policy);
        bytes32 profile =
            TaoExitProfileV3.profileHash(root, 0, VM.parseJsonBytes32(json, ".genesis.full_spec_sha3"), policyHash);
        require(vault.exitPolicyHash() == policyHash, "policy pin");
        require(vault.escapeProfileHash() == profile && resolver.profileHash() == profile, "profile pin");
        require(address(resolver).codehash == vault.exitResolverCodehash(), "resolver code pin");
        require(vault.escapeLayoutId() == TaoExitProfileV3.LAYOUT_ID, "layout");
        TaoExitResolverV3 pinned = TaoExitResolverV3(address(resolver));
        require(
            pinned.MAX_EXIT_ROWS() == 8 && vault.MAX_EXIT_CALLDATA() == 81_920 && pinned.MAX_EXIT_VALUE_BYTES() == 4_096
                && pinned.MAX_EXIT_SIBLINGS() == 256,
            "provisional exit limits"
        );
    }

    function testPhysicalKeysMatchTheNativeStateKeyEncoding() public view {
        string[8] memory labels = [
            "alice_funded",
            "alice_frozen",
            "bob_frozen",
            "carol_frozen",
            "dave_frozen",
            "erin_frozen",
            "alice_changed",
            "carol_changed"
        ];
        for (uint256 k; k < labels.length; ++k) {
            string memory rows = string.concat(".claims.", labels[k], ".rows");
            bytes32 account = VM.parseJsonBytes32(json, string.concat(".claims.", labels[k], ".account"));
            require(
                keccak256(ExitRecipient.key(account))
                    == keccak256(VM.parseJsonBytes(json, _p(rows, "recipient.physical_key"))),
                "recipient key"
            );
            require(
                keccak256(B.coinStoreKey(account))
                    == keccak256(VM.parseJsonBytes(json, _p(rows, "legacy.physical_key"))),
                "coin store key"
            );
            require(
                keccak256(B.conversionKey()) == keccak256(VM.parseJsonBytes(json, _p(rows, "conversion.physical_key"))),
                "conversion key"
            );
            bytes memory conversion = _dataOf(VM.parseJsonBytes(json, _p(rows, "conversion.value")));
            require(conversion.length == 32, "conversion handle");
            require(
                keccak256(B.mappingKey(B.readAddress(conversion, 0)))
                    == keccak256(VM.parseJsonBytes(json, _p(rows, "pairing.physical_key"))),
                "pairing key"
            );
            bytes32 store = JMT.sha3(abi.encodePacked(account, TEN, hex"fc"));
            require(
                keccak256(B.objectGroupKey(store))
                    == keccak256(VM.parseJsonBytes(json, _p(rows, "primary.physical_key"))),
                "primary store key"
            );
            require(
                keccak256(B.objectGroupKey(TEN))
                    == keccak256(VM.parseJsonBytes(json, _p(rows, "metadata.physical_key"))),
                "metadata key"
            );
        }
    }

    function _dataOf(bytes memory persisted) private pure returns (bytes memory out) {
        (uint256 offset, uint256 length) = JMT.dataBounds(persisted);
        out = new bytes(length);
        for (uint256 i; i < length; ++i) {
            out[i] = persisted[offset + i];
        }
    }

    function _word(bytes memory b, uint256 at) private pure returns (bytes32 w) {
        assembly {
            w := mload(add(add(b, 32), at))
        }
    }

    /// A vault freezes the `post_root` and `post_version` of its last accepted
    /// transition. No vault runs here: this checks only that each root and version
    /// supplied to the resolver equal those fields of the 906 public bytes of the
    /// committed transition that ends at the point, and that the version advanced
    /// by that transition's kept outputs. It does not check `pre_root` chaining or
    /// that anything accepted these bytes.
    function testSuppliedRootsArePostRootsOfTheCommittedTransitions() public view {
        string[3] memory points = ["funded", "frozen", "changed"];
        for (uint256 k; k < points.length; ++k) {
            string memory at = string.concat(".points.", points[k]);
            bytes memory pv = VM.parseJsonBytes(json, _p(at, "public_values"));
            require(pv.length == 906, "public values length");
            bytes memory domain = new bytes(25);
            for (uint256 i; i < 25; ++i) {
                domain[i] = pv[i];
            }
            require(keccak256(domain) == keccak256(abi.encodePacked("ranvier/v3/transition/v1", bytes1(0))), "domain");
            require(_word(pv, 250) == VM.parseJsonBytes32(json, _p(at, "root")), "post root");
            uint64 post = uint64(uint256(_word(pv, 282)) >> 192);
            require(post == uint64(VM.parseJsonUint(json, _p(at, "version"))), "post version");
            require(post == uint64(uint256(_word(pv, 242)) >> 192) + uint64(uint256(_word(pv, 298)) >> 192), "kept");
        }
    }

    /// The fixture's five participants and the fee holder account for the whole
    /// supply at the `frozen` snapshot (the native test checks all three points).
    /// This is a property of these states, not a bound for other states: a vault
    /// bounds claims with per-account nullifiers and a paid counter.
    function testFrozenSnapshotParticipantsAndFeeHolderEqualSupply() public view {
        string[5] memory labels = ["alice_frozen", "bob_frozen", "carol_frozen", "dave_frozen", "erin_frozen"];
        uint256 total = VM.parseJsonUint(json, ".points.frozen.holding");
        for (uint256 k; k < labels.length; ++k) {
            total += VM.parseJsonUint(json, string.concat(".claims.", labels[k], ".expect.amount"));
        }
        require(total == VM.parseUint(VM.parseJsonString(json, ".points.frozen.supply")), "participants and holder");
    }

    function _maxSiblings(Claim memory c) private pure returns (uint256 most) {
        uint256[6] memory counts = [
            c.balance.legacy.proof.siblings.length,
            c.balance.conversion.proof.siblings.length,
            c.balance.pairing.proof.siblings.length,
            c.balance.primary.proof.siblings.length,
            c.balance.metadata.proof.siblings.length,
            c.recipientProof.siblings.length
        ];
        for (uint256 i; i < counts.length; ++i) {
            if (counts[i] > most) most = counts[i];
        }
    }

    /// The pinned exit limits are provisional (rows 8, calldata 81,920, value
    /// 4,096, siblings 256). The real witnesses are far inside them; the vault
    /// would reject any call above its calldata cap before reaching the resolver.
    function testRealWitnessesFitThePinnedExitLimits() public {
        string[4] memory labels = ["alice_frozen", "bob_frozen", "alice_changed", "carol_changed"];
        uint256 cap = vault.MAX_EXIT_CALLDATA();
        TaoExitResolverV3 pinned = TaoExitResolverV3(address(resolver));
        for (uint256 k; k < labels.length; ++k) {
            Claim memory c = _claim(labels[k]);
            bytes memory call = abi.encodeCall(vault.claimEscape, (c.account, _witness(c, c)));
            require(call.length <= cap, "call over the pinned calldata cap");
            require(_maxSiblings(c) <= pinned.MAX_EXIT_SIBLINGS(), "proof over the pinned sibling cap");
            require(c.balance.metadata.value.length <= pinned.MAX_EXIT_VALUE_BYTES(), "value over the pinned cap");
            emit log_named_uint(string.concat(labels[k], " claimEscape calldata bytes"), call.length);
            emit log_named_uint(string.concat(labels[k], " deepest proof siblings"), _maxSiblings(c));
            emit log_named_uint(string.concat(labels[k], " metadata row value bytes"), c.balance.metadata.value.length);
        }
    }

    function testRegisteredRecipientsResolveAtTheirOwnRoot() public view {
        _accepts(_claim("alice_frozen"));
        _accepts(_claim("bob_frozen"));
        _accepts(_claim("alice_changed"));
        _accepts(_claim("carol_changed"));
        Claim memory first = _claim("alice_frozen");
        Claim memory second = _claim("alice_changed");
        require(first.recipient != second.recipient && first.root != second.root, "change was not a change");
        require(first.account == second.account, "same account");
    }

    function testRegistrationValueIsStoredWithRefundableStorageMetadata() public view {
        // The slot was created by a signed transaction, so its persisted StateValue
        // carries storage-deposit metadata (variant 1), unlike a genesis row.
        Claim memory c = _claim("alice_frozen");
        require(uint8(c.persisted[0]) == 1, "persisted value has no metadata");
        (uint256 offset, uint256 length) = JMT.dataBounds(c.persisted);
        require(length == 33 && uint8(c.persisted[offset]) == 0x20, "BCS vector<u8> of 32 bytes");
    }

    function testNoRegistrationInTheRootMeansNoExit() public view {
        string[4] memory labels = ["alice_funded", "carol_frozen", "dave_frozen", "erin_frozen"];
        for (uint256 k; k < labels.length; ++k) {
            Claim memory c = _claim(labels[k]);
            require(!c.registered, "fixture claims a registration");
            // An absent slot is an authenticated absence, which the exit path does not accept.
            _rejects(c.root, c.account, _witness(c, c), JMT.InvalidValue.selector, labels[k]);
        }
        // Presenting someone else's registered value under an absence proof does not help.
        Claim memory carol = _claim("carol_frozen");
        Claim memory alice = _claim("alice_frozen");
        Claim memory forged = _claim("carol_frozen");
        forged.persisted = alice.persisted;
        _rejects(
            carol.root,
            carol.account,
            _witness(carol, forged),
            JMT.InvalidProof.selector,
            "alice's value in carol's slot"
        );
    }

    function testRegistrationAfterTheFreezeCannotAuthorizeAnExit() public view {
        Claim memory frozenCarol = _claim("carol_frozen");
        Claim memory laterCarol = _claim("carol_changed");
        require(frozenCarol.root != laterCarol.root, "points are distinct");
        // Her balance rows are valid at the frozen root; only the late recipient row is offered.
        _rejects(
            frozenCarol.root,
            frozenCarol.account,
            _witness(frozenCarol, laterCarol),
            JMT.InvalidProof.selector,
            "carol's registration after the freeze"
        );
        // The same account's whole witness is accepted at the root it belongs to.
        _accepts(laterCarol);

        // A recipient change after the freeze is not seen by the frozen root either:
        // it still resolves to the recipient registered when the root was frozen.
        Claim memory frozenAlice = _claim("alice_frozen");
        Claim memory changedAlice = _claim("alice_changed");
        _rejects(
            frozenAlice.root,
            frozenAlice.account,
            _witness(frozenAlice, changedAlice),
            JMT.InvalidProof.selector,
            "alice's change after the freeze"
        );
        (bool ok, bytes memory ret) =
            _resolve(frozenAlice.root, frozenAlice.account, _witness(frozenAlice, frozenAlice));
        require(ok, "frozen claim rejected");
        (bytes32 recipient,) = abi.decode(ret, (bytes32, uint64));
        require(recipient == frozenAlice.recipient && recipient != changedAlice.recipient, "frozen recipient");
    }

    function testStaleRootAndStaleRowsAreRejected() public view {
        Claim memory frozen = _claim("alice_frozen");
        Claim memory changed = _claim("alice_changed");
        // Fresh balance rows with the superseded recipient row.
        _rejects(
            changed.root, changed.account, _witness(changed, frozen), JMT.InvalidProof.selector, "stale recipient row"
        );
        // Superseded balance rows with the fresh recipient row.
        _rejects(
            changed.root, changed.account, _witness(frozen, changed), JMT.InvalidProof.selector, "stale balance rows"
        );
        // The right witness at the wrong root, and at an arbitrary root.
        _rejects(
            changed.root,
            frozen.account,
            _witness(frozen, frozen),
            JMT.InvalidProof.selector,
            "frozen witness at the later root"
        );
        _rejects(
            frozen.root,
            changed.account,
            _witness(changed, changed),
            JMT.InvalidProof.selector,
            "later witness at the frozen root"
        );
        _rejects(
            bytes32(uint256(1)), frozen.account, _witness(frozen, frozen), JMT.InvalidProof.selector, "arbitrary root"
        );
    }

    function testAnotherAccountsRowCannotBeSubstituted() public view {
        Claim memory alice = _claim("alice_frozen");
        Claim memory bob = _claim("bob_frozen");
        require(alice.recipient != bob.recipient, "distinct recipients");
        // Bob's recipient row under alice's account.
        _rejects(alice.root, alice.account, _witness(alice, bob), JMT.InvalidProof.selector, "bob's row for alice");
        // Alice's recipient row under bob's account.
        _rejects(bob.root, bob.account, _witness(bob, alice), JMT.InvalidProof.selector, "alice's row for bob");
        // Alice's proof carrying bob's value, and bob's proof carrying alice's value.
        Claim memory mixed = _claim("alice_frozen");
        mixed.persisted = bob.persisted;
        _rejects(
            alice.root,
            alice.account,
            _witness(alice, mixed),
            JMT.InvalidProof.selector,
            "bob's value under alice's proof"
        );
        mixed = _claim("bob_frozen");
        mixed.persisted = alice.persisted;
        _rejects(
            bob.root, bob.account, _witness(bob, mixed), JMT.InvalidProof.selector, "alice's value under bob's proof"
        );
        // Alice's balance rows claimed for bob.
        _rejects(
            alice.root, bob.account, _witness(alice, bob), JMT.InvalidProof.selector, "alice's balance rows for bob"
        );
    }

    // ------------------------------------- the recipient consumer, synthetic values

    function _leaf(bytes32 owner, bytes memory data)
        private
        view
        returns (bytes32 root, bytes memory persisted, JMT.Proof memory proof)
    {
        require(data.length < 128, "one-byte length");
        persisted = bytes.concat(hex"00", bytes1(uint8(data.length)), data);
        bytes32 key = JMT.sha3(bytes.concat(KEY_SEED, ExitRecipient.key(owner)));
        bytes32 valueHash = JMT.sha3(bytes.concat(VALUE_SEED, persisted));
        proof = JMT.Proof(true, key, valueHash, new bytes32[](0));
        root = JMT.sha3(bytes.concat(LEAF_SEED, key, valueHash));
    }

    function _malformed(bytes memory data) private view returns (bytes4 selector) {
        (bytes32 root, bytes memory persisted, JMT.Proof memory proof) = _leaf(bytes32(uint256(0xa11ce)), data);
        (bool ok, bytes memory ret) = address(consumer)
            .staticcall(abi.encodeCall(consumer.prove, (root, bytes32(uint256(0xa11ce)), persisted, proof)));
        require(!ok, "malformed recipient accepted");
        selector = bytes4(ret);
    }

    /// A one-leaf tree built with the real hashing proves the control reaches the
    /// recipient check: the same construction with a canonical value is accepted.
    function testRecipientValueMustBeExactlyOneNonzeroThirtyTwoByteVector() public view {
        bytes32 recipient = bytes32(uint256(0x1234));
        (bytes32 root, bytes memory persisted, JMT.Proof memory proof) =
            _leaf(bytes32(uint256(0xa11ce)), bytes.concat(hex"20", recipient));
        require(consumer.prove(root, bytes32(uint256(0xa11ce)), persisted, proof) == recipient, "control");

        require(
            _malformed(bytes.concat(hex"20", bytes32(0))) == ExitRecipient.InvalidRecipient.selector, "zero recipient"
        );
        require(
            _malformed(bytes.concat(hex"1f", recipient)) == ExitRecipient.InvalidRecipient.selector,
            "length byte 31, 32 bytes"
        );
        require(
            _malformed(bytes.concat(hex"1f", bytes31(recipient))) == ExitRecipient.InvalidRecipient.selector,
            "31-byte vector"
        );
        require(
            _malformed(bytes.concat(hex"21", recipient, hex"01")) == ExitRecipient.InvalidRecipient.selector,
            "33-byte vector"
        );
        require(
            _malformed(bytes.concat(hex"20", recipient, hex"00")) == ExitRecipient.InvalidRecipient.selector,
            "trailing byte"
        );
        require(_malformed(hex"") == ExitRecipient.InvalidRecipient.selector, "empty value");
        // The key binds the account: a valid leaf of another owner is not this owner's.
        (bytes32 otherRoot, bytes memory otherValue, JMT.Proof memory otherProof) =
            _leaf(bytes32(uint256(0xb0b)), bytes.concat(hex"20", recipient));
        (bool ok, bytes memory ret) = address(consumer)
            .staticcall(abi.encodeCall(consumer.prove, (otherRoot, bytes32(uint256(0xa11ce)), otherValue, otherProof)));
        require(!ok && bytes4(ret) == JMT.InvalidProof.selector, "other owner's leaf");
    }

    // ----------------------------------------- the ordinary withdrawal's L1 leaf

    function _obligation(string memory at) private view returns (S.Obligation memory leaf) {
        string memory o = _p(at, "obligation");
        leaf.instance = VM.parseJsonBytes32(json, _p(o, "instance"));
        leaf.epoch = uint64(VM.parseJsonUint(json, _p(o, "epoch")));
        leaf.height = uint64(VM.parseJsonUint(json, _p(o, "height")));
        leaf.index = uint64(VM.parseJsonUint(json, _p(o, "index")));
        leaf.intent = VM.parseJsonBytes32(json, _p(o, "intent"));
        leaf.kind = uint8(VM.parseJsonUint(json, _p(o, "kind")));
        leaf.amount = uint64(VM.parseJsonUint(json, _p(o, "amount")));
        leaf.beneficiary = VM.parseJsonBytes32(json, _p(o, "beneficiary"));
    }

    function testOrdinaryWithdrawalPaysTheExplicitBeneficiaryNotTheRegisteredRecipient() public view {
        for (uint256 k; k < 2; ++k) {
            string memory at = string.concat(".payouts[", k == 0 ? "0" : "1", "]");
            S.Obligation memory leaf = _obligation(at);
            bytes32 root = VM.parseJsonBytes32(json, _p(at, "outbox_root"));
            S.Obligation[] memory leaves = new S.Obligation[](1);
            leaves[0] = leaf;
            require(uint64(VM.parseJsonUint(json, _p(at, "outbox_count"))) == 1, "one leaf");
            require(S.outboxRoot(leaves) == root, "outbox root");
            require(S.verifyInclusion(root, 1, leaf, new bytes32[](0)), "inclusion");
            bytes32 explicit = VM.parseJsonBytes32(json, _p(at, "explicit_beneficiary"));
            require(leaf.beneficiary == explicit && leaf.kind == 0, "explicit beneficiary");
            bytes32 request = sha256(
                abi.encodePacked(
                    "ranvier/tao-withdrawal/request/v1",
                    bytes1(0),
                    VM.parseJsonBytes32(json, _p(at, "sender")),
                    uint64(VM.parseJsonUint(json, _p(at, "nonce"))),
                    leaf.amount,
                    explicit
                )
            );
            require(S.withdrawalIntent(leaf.instance, request) == leaf.intent, "intent");
            S.Obligation memory moved = _obligation(at);
            moved.beneficiary = bytes32(uint256(moved.beneficiary) ^ 1);
            require(!S.verifyInclusion(root, 1, moved, new bytes32[](0)), "a changed beneficiary verified");
        }
        // alice is registered and her withdrawal still pays the beneficiary she named.
        bytes32 registered = VM.parseJsonBytes32(json, ".payouts[0].registered_recipient");
        require(
            registered == VM.parseJsonBytes32(json, ".claims.alice_frozen.expect.recipient"), "alice's registration"
        );
        require(registered != _obligation(".payouts[0]").beneficiary, "withdrawal followed the registration");
    }
}
