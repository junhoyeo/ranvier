// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity ^0.8.30;

import {AptosSparseMerkle as JMT} from "../src/AptosSparseMerkle.sol";
import {ExitRecipient} from "../src/ExitRecipient.sol";

interface VmRecipient {
    function mockCall(address, bytes calldata, bytes calldata) external;
}

contract RecipientHarness {
    function key(bytes32 owner) external pure returns (bytes memory) {
        return ExitRecipient.key(owner);
    }

    function prove(bytes32 root, bytes32 owner, bytes memory value, JMT.Proof memory proof)
        external
        view
        returns (bytes32)
    {
        return ExitRecipient.prove(root, owner, value, proof);
    }
}

contract ExitRecipientTest {
    VmRecipient constant vm = VmRecipient(address(uint160(uint256(keccak256("hevm cheat code")))));
    RecipientHarness h;
    bytes32 constant KEY = hex"a38e8810443a361e3face372baf0d0867aa007ce9a93f4952c495c87c45e7c70";
    bytes32 constant VALUE = hex"37ff6739a7484072aec69485c45fbf74c03cb78c25f193a8b19146450c3c67b5";
    bytes32 constant ROOT = hex"cdf46bbefba0c32a17215710ee93b3cf7dfd60ff0f2fce3ee51c8360f5e27ea5";

    function setUp() public {
        h = new RecipientHarness();
        vm.mockCall(
            address(0x400),
            hex"14715f27d7ab9aad7041a4809fbb1dc5bcd80e0c5ee58c18469f1fde7bd347e40000000000000000000000000000000000000000000000000000000000000000023f0100000000000000000000000000000000000000000000000000000000000a11ce0e657869745f726563697069656e740d45786974526563697069656e7400",
            abi.encode(bytes32(hex"551a0ab2a8dccbb7f2a899b2b04e994e08ec387259de7c1e529187cbfc989a44"))
        );
        vm.mockCall(
            address(0x400),
            hex"14715f27d7ab9aad7041a4809fbb1dc5bcd80e0c5ee58c18469f1fde7bd347e40000000000000000000000000000000000000000000000000000000000000000013f0100000000000000000000000000000000000000000000000000000000000a11ce0e657869745f726563697069656e740d45786974526563697069656e7400",
            abi.encode(bytes32(hex"a38e8810443a361e3face372baf0d0867aa007ce9a93f4952c495c87c45e7c70"))
        );
        vm.mockCall(
            address(0x400),
            hex"f23de2fd4cb9705bff983c28e48638d29707ad5e0fc73d5db94b50dfd36dbcfa0021201111111111111111111111111111111111111111111111111111111111111111",
            abi.encode(bytes32(hex"37ff6739a7484072aec69485c45fbf74c03cb78c25f193a8b19146450c3c67b5"))
        );
        vm.mockCall(
            address(0x400),
            hex"9df5ce426e6c3cc7a648886c12b661d7d87cba44ce9b7c3b8579bac5b8e8519ba38e8810443a361e3face372baf0d0867aa007ce9a93f4952c495c87c45e7c7037ff6739a7484072aec69485c45fbf74c03cb78c25f193a8b19146450c3c67b5",
            abi.encode(bytes32(hex"cdf46bbefba0c32a17215710ee93b3cf7dfd60ff0f2fce3ee51c8360f5e27ea5"))
        );
        vm.mockCall(
            address(0x400),
            hex"f23de2fd4cb9705bff983c28e48638d29707ad5e0fc73d5db94b50dfd36dbcfa0021200000000000000000000000000000000000000000000000000000000000000000",
            abi.encode(bytes32(hex"2eadd5871b6f2e753c306a843c237b09ff17e10c2d4e9ee352c4c8243fd63d9a"))
        );
        vm.mockCall(
            address(0x400),
            hex"9df5ce426e6c3cc7a648886c12b661d7d87cba44ce9b7c3b8579bac5b8e8519ba38e8810443a361e3face372baf0d0867aa007ce9a93f4952c495c87c45e7c702eadd5871b6f2e753c306a843c237b09ff17e10c2d4e9ee352c4c8243fd63d9a",
            abi.encode(bytes32(hex"08568ebf0348bc1b228e9690a470ad0b2dec2431991e91a5f46cb4e228d6f523"))
        );
        vm.mockCall(
            address(0x400),
            hex"f23de2fd4cb9705bff983c28e48638d29707ad5e0fc73d5db94b50dfd36dbcfa00201f11111111111111111111111111111111111111111111111111111111111111",
            abi.encode(bytes32(hex"601b63de5c58652b4a2cbfddeb02485231cf4b29af4c4b143ef6e1a34b5e2f75"))
        );
        vm.mockCall(
            address(0x400),
            hex"9df5ce426e6c3cc7a648886c12b661d7d87cba44ce9b7c3b8579bac5b8e8519ba38e8810443a361e3face372baf0d0867aa007ce9a93f4952c495c87c45e7c70601b63de5c58652b4a2cbfddeb02485231cf4b29af4c4b143ef6e1a34b5e2f75",
            abi.encode(bytes32(hex"eff4b1e4c9fc9c2c723d94a01b5819c9589faedad295f00950bb34b3a1701597"))
        );
        vm.mockCall(
            address(0x400),
            hex"f23de2fd4cb9705bff983c28e48638d29707ad5e0fc73d5db94b50dfd36dbcfa0022a0001111111111111111111111111111111111111111111111111111111111111111",
            abi.encode(bytes32(hex"6683f71a6c3b3a08bf029e27a259829d835bbbe392851f5dbdd07e6117483eac"))
        );
        vm.mockCall(
            address(0x400),
            hex"9df5ce426e6c3cc7a648886c12b661d7d87cba44ce9b7c3b8579bac5b8e8519ba38e8810443a361e3face372baf0d0867aa007ce9a93f4952c495c87c45e7c706683f71a6c3b3a08bf029e27a259829d835bbbe392851f5dbdd07e6117483eac",
            abi.encode(bytes32(hex"d2d9d805f4c2bb7ca58c81ab0b11925616f312fab3dbe0ec962946c4a5f99142"))
        );
        vm.mockCall(
            address(0x400),
            hex"f23de2fd4cb9705bff983c28e48638d29707ad5e0fc73d5db94b50dfd36dbcfa002220111111111111111111111111111111111111111111111111111111111111111100",
            abi.encode(bytes32(hex"59cb9b9357058382a3683e5020caceb3ae36d575742d7bf50ac56a08b7e1c7a9"))
        );
        vm.mockCall(
            address(0x400),
            hex"9df5ce426e6c3cc7a648886c12b661d7d87cba44ce9b7c3b8579bac5b8e8519ba38e8810443a361e3face372baf0d0867aa007ce9a93f4952c495c87c45e7c7059cb9b9357058382a3683e5020caceb3ae36d575742d7bf50ac56a08b7e1c7a9",
            abi.encode(bytes32(hex"4778e44950501adaba7e1726b72844aad4fc4a1e3bdc5439ba667f46643cd141"))
        );
    }

    function proof(bytes32 v) internal pure returns (JMT.Proof memory) {
        return JMT.Proof(true, KEY, v, new bytes32[](0));
    }

    function testRecipientAndFixedKey() public view {
        require(
            keccak256(h.key(bytes32(uint256(1))))
                == keccak256(
                    hex"0000000000000000000000000000000000000000000000000000000000000000013f0100000000000000000000000000000000000000000000000000000000000a11ce0e657869745f726563697069656e740d45786974526563697069656e7400"
                )
        );
        require(
            h.prove(
                ROOT,
                bytes32(uint256(1)),
                hex"0021201111111111111111111111111111111111111111111111111111111111111111",
                proof(VALUE)
            ) == bytes32(hex"1111111111111111111111111111111111111111111111111111111111111111")
        );
    }

    function testRejectSubstitution() public {
        (bool ok, bytes memory reason) = address(h)
            .call(
                abi.encodeCall(
                    h.prove,
                    (
                        ROOT,
                        bytes32(uint256(2)),
                        hex"0021201111111111111111111111111111111111111111111111111111111111111111",
                        proof(VALUE)
                    )
                )
            );
        require(!ok && bytes4(reason) == JMT.InvalidProof.selector);
        (ok,) = address(h)
            .call(
                abi.encodeCall(
                    h.prove,
                    (
                        bytes32(uint256(4)),
                        bytes32(uint256(1)),
                        hex"0021201111111111111111111111111111111111111111111111111111111111111111",
                        proof(VALUE)
                    )
                )
            );
        require(!ok);
        (ok,) = address(h)
            .call(
                abi.encodeCall(
                    h.prove,
                    (
                        ROOT,
                        bytes32(uint256(1)),
                        hex"0021201111111111111111111111111111111111111111111111111111111111111111",
                        proof(bytes32(uint256(9)))
                    )
                )
            );
        require(!ok);
    }

    function testRejectMalformed0() public {
        (bool ok,) = address(h)
            .call(
                abi.encodeCall(
                    h.prove,
                    (
                        bytes32(hex"08568ebf0348bc1b228e9690a470ad0b2dec2431991e91a5f46cb4e228d6f523"),
                        bytes32(uint256(1)),
                        hex"0021200000000000000000000000000000000000000000000000000000000000000000",
                        proof(bytes32(hex"2eadd5871b6f2e753c306a843c237b09ff17e10c2d4e9ee352c4c8243fd63d9a"))
                    )
                )
            );
        require(!ok);
    }

    function testRejectMalformed1() public {
        (bool ok,) = address(h)
            .call(
                abi.encodeCall(
                    h.prove,
                    (
                        bytes32(hex"eff4b1e4c9fc9c2c723d94a01b5819c9589faedad295f00950bb34b3a1701597"),
                        bytes32(uint256(1)),
                        hex"00201f11111111111111111111111111111111111111111111111111111111111111",
                        proof(bytes32(hex"601b63de5c58652b4a2cbfddeb02485231cf4b29af4c4b143ef6e1a34b5e2f75"))
                    )
                )
            );
        require(!ok);
    }

    function testRejectMalformed2() public {
        (bool ok,) = address(h)
            .call(
                abi.encodeCall(
                    h.prove,
                    (
                        bytes32(hex"d2d9d805f4c2bb7ca58c81ab0b11925616f312fab3dbe0ec962946c4a5f99142"),
                        bytes32(uint256(1)),
                        hex"0022a0001111111111111111111111111111111111111111111111111111111111111111",
                        proof(bytes32(hex"6683f71a6c3b3a08bf029e27a259829d835bbbe392851f5dbdd07e6117483eac"))
                    )
                )
            );
        require(!ok);
    }

    function testRejectMalformed3() public {
        (bool ok,) = address(h)
            .call(
                abi.encodeCall(
                    h.prove,
                    (
                        bytes32(hex"4778e44950501adaba7e1726b72844aad4fc4a1e3bdc5439ba667f46643cd141"),
                        bytes32(uint256(1)),
                        hex"002220111111111111111111111111111111111111111111111111111111111111111100",
                        proof(bytes32(hex"59cb9b9357058382a3683e5020caceb3ae36d575742d7bf50ac56a08b7e1c7a9"))
                    )
                )
            );
        require(!ok);
    }
}
