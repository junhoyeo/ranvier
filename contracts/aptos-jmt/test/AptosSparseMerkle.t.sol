// SPDX-License-Identifier: AGPL-3.0-only
pragma solidity ^0.8.30;
import {JmtHarness} from "./JmtHarness.sol";
import {AptosSparseMerkle as J} from "../src/AptosSparseMerkle.sol";

interface Vm {
    function mockCall(address, bytes calldata, bytes calldata) external;
}

contract AptosSparseMerkleTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    JmtHarness h;

    function setUp() public {
        h = new JmtHarness();
        vm.mockCall(
            address(0x400),
            hex"14715f27d7ab9aad7041a4809fbb1dc5bcd80e0c5ee58c18469f1fde7bd347e4011b854694ae746cdbd8d44186ca4929b2b337df21d1c74633be19b2710552fdca0619dc29a0aac8fa146714058e8dd6d2d0f3bdf5f6331907bf91f3acd81e6935",
            abi.encode(bytes32(hex"6e4b28d40f98a106a65163530924c0dcb40c1349d3aa915d108b4d6cfc1ddb19"))
        );
        vm.mockCall(
            address(0x400),
            hex"f23de2fd4cb9705bff983c28e48638d29707ad5e0fc73d5db94b50dfd36dbcfa0010a6e1f505000000000000000000000000",
            abi.encode(bytes32(hex"99254fc491a48c4d3cbed75882f24650934352da2ebae8ba92c3acbf40314749"))
        );
        vm.mockCall(
            address(0x400),
            hex"9df5ce426e6c3cc7a648886c12b661d7d87cba44ce9b7c3b8579bac5b8e8519b6e4b28d40f98a106a65163530924c0dcb40c1349d3aa915d108b4d6cfc1ddb1999254fc491a48c4d3cbed75882f24650934352da2ebae8ba92c3acbf40314749",
            abi.encode(bytes32(hex"527cd70edf11f8ca86ed02e54c65759c27b18906a2447d1b688f7dbcc899cd11"))
        );
        vm.mockCall(
            address(0x400),
            hex"6738db124643f427d7b7d92c0cc11ac9ef1caaaaec2ac77145646e1d293e6b38527cd70edf11f8ca86ed02e54c65759c27b18906a2447d1b688f7dbcc899cd11127b63ef060011c236d779ced32cf522ac187a2834596429288d1c7e215efc56",
            abi.encode(bytes32(hex"eb2120c457dcfd75c2d0471e08efcbe65974c47917ae3fcd4a647ef084d11e24"))
        );
        vm.mockCall(
            address(0x400),
            hex"6738db124643f427d7b7d92c0cc11ac9ef1caaaaec2ac77145646e1d293e6b385350415253455f4d45524b4c455f504c414345484f4c4445525f484153480000eb2120c457dcfd75c2d0471e08efcbe65974c47917ae3fcd4a647ef084d11e24",
            abi.encode(bytes32(hex"dbceb34a22a6b4b6b71d663293cc35b019290b2bff90406e6ee3ae4361f1b6f0"))
        );
        vm.mockCall(
            address(0x400),
            hex"6738db124643f427d7b7d92c0cc11ac9ef1caaaaec2ac77145646e1d293e6b38dbceb34a22a6b4b6b71d663293cc35b019290b2bff90406e6ee3ae4361f1b6f05350415253455f4d45524b4c455f504c414345484f4c4445525f484153480000",
            abi.encode(bytes32(hex"dd80279c9e1eac4907478a711c9abfe18f9d723b2f42078d5e1d79df55f570e5"))
        );
        vm.mockCall(
            address(0x400),
            hex"6738db124643f427d7b7d92c0cc11ac9ef1caaaaec2ac77145646e1d293e6b38dd80279c9e1eac4907478a711c9abfe18f9d723b2f42078d5e1d79df55f570e55350415253455f4d45524b4c455f504c414345484f4c4445525f484153480000",
            abi.encode(bytes32(hex"5c76bd979257d85bf43661321301fae1f0418c4ab126f2d633a8c2ea5ec7c77c"))
        );
        vm.mockCall(
            address(0x400),
            hex"6738db124643f427d7b7d92c0cc11ac9ef1caaaaec2ac77145646e1d293e6b385350415253455f4d45524b4c455f504c414345484f4c4445525f4841534800005c76bd979257d85bf43661321301fae1f0418c4ab126f2d633a8c2ea5ec7c77c",
            abi.encode(bytes32(hex"263e02bb9d136cdae00af254545ebacce9002b4906124ec6305277eccaa9589e"))
        );
        vm.mockCall(
            address(0x400),
            hex"6738db124643f427d7b7d92c0cc11ac9ef1caaaaec2ac77145646e1d293e6b38263e02bb9d136cdae00af254545ebacce9002b4906124ec6305277eccaa9589e5350415253455f4d45524b4c455f504c414345484f4c4445525f484153480000",
            abi.encode(bytes32(hex"e9fe6e57bfbaeff84ab0ee7a7755634e7affda1c6082da18a39bebfe4cb8ef78"))
        );
        vm.mockCall(
            address(0x400),
            hex"6738db124643f427d7b7d92c0cc11ac9ef1caaaaec2ac77145646e1d293e6b38e9fe6e57bfbaeff84ab0ee7a7755634e7affda1c6082da18a39bebfe4cb8ef782dceab9f0efb981ffcabca82aeecdd6e899576f74c713a3a8e3d1eb9fbd01adf",
            abi.encode(bytes32(hex"4a96b2552fb276450040eb1bc01a289ea46e8dc44ab29e0fef85711eb3a5696d"))
        );
        vm.mockCall(
            address(0x400),
            hex"6738db124643f427d7b7d92c0cc11ac9ef1caaaaec2ac77145646e1d293e6b3854526653d2a1f3087d9776270a0092e8cb86b87dc4c7e5397232a2ba7d4e7b044a96b2552fb276450040eb1bc01a289ea46e8dc44ab29e0fef85711eb3a5696d",
            abi.encode(bytes32(hex"1b996f3403c167ae6ae88eeb264637cb29da252a00519e2044cd0dab97186949"))
        );
        vm.mockCall(
            address(0x400),
            hex"6738db124643f427d7b7d92c0cc11ac9ef1caaaaec2ac77145646e1d293e6b38929cf1f01eab2f603128d1ef55ff251a252adfd59201d834e0e18d6a4225a2541b996f3403c167ae6ae88eeb264637cb29da252a00519e2044cd0dab97186949",
            abi.encode(bytes32(hex"1f7a16d222405ffb47a37bee5f01aa21647aa2d2af28622624340aa47d2bb2a8"))
        );
        vm.mockCall(
            address(0x400),
            hex"6738db124643f427d7b7d92c0cc11ac9ef1caaaaec2ac77145646e1d293e6b38e17473b77d6fab2a0d1858b802ad00518c8cd4189ee17bb62c939e52da0bd6361f7a16d222405ffb47a37bee5f01aa21647aa2d2af28622624340aa47d2bb2a8",
            abi.encode(bytes32(hex"10da7a75af615cb3eec67ffe79ab24b6bdbaf45946e7e1fe8fb25812d38ad989"))
        );
        vm.mockCall(
            address(0x400),
            hex"6738db124643f427d7b7d92c0cc11ac9ef1caaaaec2ac77145646e1d293e6b3810da7a75af615cb3eec67ffe79ab24b6bdbaf45946e7e1fe8fb25812d38ad989ac778c16e51ac1ec47d15f5d2e86638000bd04ace9efcaa6173ca15bb8a273cb",
            abi.encode(bytes32(hex"12617d1f08034258422b064dd3b6302a5f946a71a95fe9518a058ac1d8e051c6"))
        );
        vm.mockCall(
            address(0x400),
            hex"6738db124643f427d7b7d92c0cc11ac9ef1caaaaec2ac77145646e1d293e6b38f15fedad6d0831bf406bb8d1690b1854e6d2c6936c1ff5329ed99236343cb8b112617d1f08034258422b064dd3b6302a5f946a71a95fe9518a058ac1d8e051c6",
            abi.encode(bytes32(hex"224a205708724608f1cf74baf3b714304f48f409550301fb9131e7a0903f5fe9"))
        );
        vm.mockCall(
            address(0x400),
            hex"6738db124643f427d7b7d92c0cc11ac9ef1caaaaec2ac77145646e1d293e6b38bf1b625934287eba8ba9b893214f286383eb45ce8fe84d9ccfa71e7d4a5061d9224a205708724608f1cf74baf3b714304f48f409550301fb9131e7a0903f5fe9",
            abi.encode(bytes32(hex"648e7e4d5625ddfca16d161f04717d0e7c1de59b665115d71dec62555d77e131"))
        );
        vm.mockCall(
            address(0x400),
            hex"6738db124643f427d7b7d92c0cc11ac9ef1caaaaec2ac77145646e1d293e6b38648e7e4d5625ddfca16d161f04717d0e7c1de59b665115d71dec62555d77e1312b1edd5bd89bc97b8366655fea96f868163883613b934d3aa07ab225e73bf37e",
            abi.encode(bytes32(hex"cdd3d5ced976e70e6a69d8a0a6523ea3f4e012f0bc306da954fb89868356288a"))
        );
    }

    function fixture() internal pure returns (J.Proof memory proof) {
        proof.hasLeaf = true;
        proof.leafKey = hex"6e4b28d40f98a106a65163530924c0dcb40c1349d3aa915d108b4d6cfc1ddb19";
        proof.leafValueHash = hex"99254fc491a48c4d3cbed75882f24650934352da2ebae8ba92c3acbf40314749";
        proof.siblings = new bytes32[](14);
        proof.siblings[0] = hex"2b1edd5bd89bc97b8366655fea96f868163883613b934d3aa07ab225e73bf37e";
        proof.siblings[1] = hex"bf1b625934287eba8ba9b893214f286383eb45ce8fe84d9ccfa71e7d4a5061d9";
        proof.siblings[2] = hex"f15fedad6d0831bf406bb8d1690b1854e6d2c6936c1ff5329ed99236343cb8b1";
        proof.siblings[3] = hex"ac778c16e51ac1ec47d15f5d2e86638000bd04ace9efcaa6173ca15bb8a273cb";
        proof.siblings[4] = hex"e17473b77d6fab2a0d1858b802ad00518c8cd4189ee17bb62c939e52da0bd636";
        proof.siblings[5] = hex"929cf1f01eab2f603128d1ef55ff251a252adfd59201d834e0e18d6a4225a254";
        proof.siblings[6] = hex"54526653d2a1f3087d9776270a0092e8cb86b87dc4c7e5397232a2ba7d4e7b04";
        proof.siblings[7] = hex"2dceab9f0efb981ffcabca82aeecdd6e899576f74c713a3a8e3d1eb9fbd01adf";
        proof.siblings[8] = hex"5350415253455f4d45524b4c455f504c414345484f4c4445525f484153480000";
        proof.siblings[9] = hex"5350415253455f4d45524b4c455f504c414345484f4c4445525f484153480000";
        proof.siblings[10] = hex"5350415253455f4d45524b4c455f504c414345484f4c4445525f484153480000";
        proof.siblings[11] = hex"5350415253455f4d45524b4c455f504c414345484f4c4445525f484153480000";
        proof.siblings[12] = hex"5350415253455f4d45524b4c455f504c414345484f4c4445525f484153480000";
        proof.siblings[13] = hex"127b63ef060011c236d779ced32cf522ac187a2834596429288d1c7e215efc56";
    }

    function testRealNativeInclusion() public view {
        require(
            h.verify(
                hex"cdd3d5ced976e70e6a69d8a0a6523ea3f4e012f0bc306da954fb89868356288a",
                hex"011b854694ae746cdbd8d44186ca4929b2b337df21d1c74633be19b2710552fdca0619dc29a0aac8fa146714058e8dd6d2d0f3bdf5f6331907bf91f3acd81e6935",
                true,
                hex"0010a6e1f505000000000000000000000000",
                fixture()
            )
        );
    }

    function testWrongRootAndValueFail() public {
        try h.verify(
            bytes32(0),
            hex"011b854694ae746cdbd8d44186ca4929b2b337df21d1c74633be19b2710552fdca0619dc29a0aac8fa146714058e8dd6d2d0f3bdf5f6331907bf91f3acd81e6935",
            true,
            hex"0010a6e1f505000000000000000000000000",
            fixture()
        ) {
            revert();
        } catch {}
        try h.verify(
            hex"cdd3d5ced976e70e6a69d8a0a6523ea3f4e012f0bc306da954fb89868356288a",
            hex"011b854694ae746cdbd8d44186ca4929b2b337df21d1c74633be19b2710552fdca0619dc29a0aac8fa146714058e8dd6d2d0f3bdf5f6331907bf91f3acd81e6935",
            true,
            hex"0010ff",
            fixture()
        ) {
            revert();
        } catch {}
    }

    // This is derived from a real inclusion by grinding a distinct key with
    // the same 14-bit path; it is not an independently exported native absence.
    function testDerivedNeighborAbsence() public {
        vm.mockCall(
            address(0x400),
            hex"14715f27d7ab9aad7041a4809fbb1dc5bcd80e0c5ee58c18469f1fde7bd347e4011b854694ae746cdbd8d44186ca4929b2b337df21d1c74633be19b2710552fdca0619dc29a0aac8fa146714058e8dd6d2d0f3bdf5f6331907bf91f3acd81e6935ad7e0000",
            abi.encode(bytes32(hex"6e4bebd9524e61099fc151822c4c91d7a8a3d9d7c2769780cd349d1749174500"))
        );
        require(
            h.verify(
                hex"cdd3d5ced976e70e6a69d8a0a6523ea3f4e012f0bc306da954fb89868356288a",
                hex"011b854694ae746cdbd8d44186ca4929b2b337df21d1c74633be19b2710552fdca0619dc29a0aac8fa146714058e8dd6d2d0f3bdf5f6331907bf91f3acd81e6935ad7e0000",
                false,
                hex"",
                fixture()
            )
        );
        J.Proof memory p = fixture();
        p.leafKey = hex"6e4bebd9524e61099fc151822c4c91d7a8a3d9d7c2769780cd349d1749174500";
        try h.verify(
            hex"cdd3d5ced976e70e6a69d8a0a6523ea3f4e012f0bc306da954fb89868356288a",
            hex"011b854694ae746cdbd8d44186ca4929b2b337df21d1c74633be19b2710552fdca0619dc29a0aac8fa146714058e8dd6d2d0f3bdf5f6331907bf91f3acd81e6935ad7e0000",
            false,
            hex"",
            p
        ) {
            revert();
        } catch {}
    }

    function testAbsentEmptyTreeAndPathLimit() public {
        bytes memory key = hex"12";
        vm.mockCall(
            address(0x400),
            abi.encodePacked(bytes32(hex"14715f27d7ab9aad7041a4809fbb1dc5bcd80e0c5ee58c18469f1fde7bd347e4"), key),
            abi.encode(bytes32(uint256(1)))
        );
        J.Proof memory p;
        p.siblings = new bytes32[](0);
        require(h.verify(hex"5350415253455f4d45524b4c455f504c414345484f4c4445525f484153480000", key, false, hex"", p));
        p.siblings = new bytes32[](257);
        try h.verify(bytes32(0), key, false, hex"", p) {
            revert();
        } catch {}
    }

    function testShortHashResponseRejected() public {
        bytes memory key = hex"99";
        vm.mockCall(
            address(0x400),
            abi.encodePacked(bytes32(hex"14715f27d7ab9aad7041a4809fbb1dc5bcd80e0c5ee58c18469f1fde7bd347e4"), key),
            hex"abcd"
        );
        J.Proof memory p;
        p.siblings = new bytes32[](0);
        try h.verify(bytes32(0), key, false, hex"", p) {
            revert();
        } catch {}
    }

    function testCanonicalWrongValueRejected() public {
        vm.mockCall(
            address(0x400),
            hex"f23de2fd4cb9705bff983c28e48638d29707ad5e0fc73d5db94b50dfd36dbcfa0010a6e1f505000000000000000000000001",
            abi.encode(bytes32(hex"76e85d8506f5f6c444b5d66b4d9c514844a4081c831643f7c68c096b44bb1eb1"))
        );
        try h.verify(
            hex"cdd3d5ced976e70e6a69d8a0a6523ea3f4e012f0bc306da954fb89868356288a",
            hex"011b854694ae746cdbd8d44186ca4929b2b337df21d1c74633be19b2710552fdca0619dc29a0aac8fa146714058e8dd6d2d0f3bdf5f6331907bf91f3acd81e6935",
            true,
            hex"0010a6e1f505000000000000000000000001",
            fixture()
        ) {
            revert();
        } catch {}
    }

    function testCanonicalBounds() public view {
        (uint256 off, uint256 len) = h.bounds(hex"000101");
        require(off == 2 && len == 1);
        (off, len) = h.bounds(hex"0101010003000000000000002a00000000000000");
        require(off == 2 && len == 1);
        (off, len) = h.bounds(hex"01010101030000000000000007000000000000002a00000000000000");
        require(off == 2 && len == 1);
    }

    function testNoncanonicalRejected() public {
        try h.bounds(hex"00810001") {
            revert();
        } catch {}
        try h.bounds(hex"01010101030000000000000000000000000000002a00000000000000") {
            revert();
        } catch {}
    }
}
