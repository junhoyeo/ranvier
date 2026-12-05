// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;
import {TaoInclusion} from "./TaoInclusion.sol";

contract TaoInclusionTest {
    function testVectorThree2() public pure {
        bytes memory leaf =
            hex"72616e766965722f74616f2d6f626c69676174696f6e2f6c6561662f76310001010101010101010101010101010101010101010101010101010101010101010000000000000005010203040506070800000000000000023e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e0000000000000010024848484848484848484848484848484848484848484848484848484848484848";
        bytes32[] memory siblings = new bytes32[](1);
        siblings[0] = hex"7948a29cce2efe08ab3832d0bb1ad1badb9e8a1ad27f19c6f3de08516a4c6d93";
        bytes32 root = hex"b9a41f0825304abe38740d242a53850daa6b3bd2df3cc611bbc6023e31734fa8";
        require(TaoInclusion.verify(leaf, 3, 2, siblings, root));
        require(!TaoInclusion.verify(leaf, 3, 2, siblings, bytes32(uint256(root) ^ 1)));
        require(!TaoInclusion.verify(leaf, 3, 3, siblings, root));
        require(!TaoInclusion.verify(leaf, 0, 2, siblings, root));
        bytes32[] memory extra = new bytes32[](2);
        for (uint256 j; j < siblings.length; ++j) {
            extra[j] = siblings[j];
        }
        require(!TaoInclusion.verify(leaf, 3, 2, extra, root));
        leaf[119] = bytes1(uint8(2));
        require(!TaoInclusion.verify(leaf, 3, 2, siblings, root));
    }

    function testVectorFive1() public pure {
        bytes memory leaf =
            hex"72616e766965722f74616f2d6f626c69676174696f6e2f6c6561662f76310001010101010101010101010101010101010101010101010101010101010101010000000000000005010203040506070800000000000000013d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d0100000000000010014747474747474747474747474747474747474747474747474747474747474747";
        bytes32[] memory siblings = new bytes32[](3);
        siblings[0] = hex"c0141ce7f314b66177fb0bd53d2a557189b9183af88e1fd229f6bbf6180cbb44";
        siblings[1] = hex"c617f1f9f23de3478d21bb209abb5c0560cb6891a2169e981654cf6a0edfed62";
        siblings[2] = hex"99d86da580dc74f388cf8f8da83a45cce596c1045843ca26ddd18ccf98449667";
        bytes32 root = hex"fb99f8203e8a7f86ac8a0d25011e08e0d8f962dd04a3ef411414483e60410075";
        require(TaoInclusion.verify(leaf, 5, 1, siblings, root));
        require(!TaoInclusion.verify(leaf, 5, 1, siblings, bytes32(uint256(root) ^ 1)));
        require(!TaoInclusion.verify(leaf, 5, 2, siblings, root));
        require(!TaoInclusion.verify(leaf, 0, 1, siblings, root));
        bytes32[] memory extra = new bytes32[](4);
        for (uint256 j; j < siblings.length; ++j) {
            extra[j] = siblings[j];
        }
        require(!TaoInclusion.verify(leaf, 5, 1, extra, root));
        leaf[119] = bytes1(uint8(2));
        require(!TaoInclusion.verify(leaf, 5, 1, siblings, root));
    }

    function testVectorFive4() public pure {
        bytes memory leaf =
            hex"72616e766965722f74616f2d6f626c69676174696f6e2f6c6561662f763100010101010101010101010101010101010101010101010101010101010101010100000000000000050102030405060708000000000000000440404040404040404040404040404040404040404040404040404040404040400000000000000010044a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a";
        bytes32[] memory siblings = new bytes32[](1);
        siblings[0] = hex"9a39418c22e8b3bfaceb7f99de306d5adf5ac81d6842d53e414ff261bd084fc4";
        bytes32 root = hex"fb99f8203e8a7f86ac8a0d25011e08e0d8f962dd04a3ef411414483e60410075";
        require(TaoInclusion.verify(leaf, 5, 4, siblings, root));
        require(!TaoInclusion.verify(leaf, 5, 4, siblings, bytes32(uint256(root) ^ 1)));
        require(!TaoInclusion.verify(leaf, 5, 5, siblings, root));
        require(!TaoInclusion.verify(leaf, 0, 4, siblings, root));
        bytes32[] memory extra = new bytes32[](2);
        for (uint256 j; j < siblings.length; ++j) {
            extra[j] = siblings[j];
        }
        require(!TaoInclusion.verify(leaf, 5, 4, extra, root));
        leaf[119] = bytes1(uint8(2));
        require(!TaoInclusion.verify(leaf, 5, 4, siblings, root));
    }
}
