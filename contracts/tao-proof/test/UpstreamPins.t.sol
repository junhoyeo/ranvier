// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

interface Vm {
    function projectRoot() external view returns (string memory);
    function readFile(string calldata) external view returns (string memory);
}

/// Verify the vendored upstream verifier files are byte-identical to the pins
/// in `qualification/sp1-groth16/fetch_inputs.py`. Any local edit to an
/// upstream file fails here, so the genuine-proof negative control cannot be
/// silently repointed at modified code.
contract UpstreamPinsTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function checkPin(string memory relative, string memory expectedHex) private view {
        string memory path = string.concat(vm.projectRoot(), "/", relative);
        require(sha256(bytes(vm.readFile(path))) == fromHex(expectedHex), "upstream pin mismatch");
    }

    function fromHex(string memory hex_) private pure returns (bytes32) {
        bytes memory raw = bytes(hex_);
        bytes32 out;
        for (uint256 i; i < 32; ++i) {
            uint8 hi = uint8(raw[2 * i]);
            uint8 lo = uint8(raw[2 * i + 1]);
            out |= bytes32((uint256(nibble(hi) * 16 + nibble(lo)) << (248 - 8 * i)));
        }
        return out;
    }

    function nibble(uint8 c) private pure returns (uint8) {
        if (c >= 48 && c <= 57) return c - 48; // 0-9
        if (c >= 97 && c <= 102) return c - 87; // a-f
        revert("hex digit");
    }

    function test498PortIsSingleAddressChange() public view {
        string memory root = vm.projectRoot();
        bytes memory source = bytes(vm.readFile(string.concat(root, "/upstream/src/v6.1.0/Groth16Verifier.sol")));
        bytes memory port = bytes(vm.readFile(string.concat(root, "/upstream/src/v6.1.0-498/Groth16Verifier.sol")));
        require(source.length == port.length, "port length");
        uint256 changes;
        for (uint256 i; i < source.length; ++i) {
            if (source[i] != port[i]) {
                require(source[i] == bytes1("6") && port[i] == bytes1("9"), "unexpected port change");
                ++changes;
            }
        }
        require(changes == 1, "port must change one byte");
        checkPin("upstream/src/v6.1.0-498/Groth16Verifier.sol", "c69124001c10bdaa491d0fe806e37cc3b94ab814cc14ba893298a1562458293c");
        checkPin("upstream/src/v6.1.0-498/SP1VerifierGroth16.sol", "48e1db5baca3b102242ebd88280b3689a088076688146cd0d98876f5dacb76d0");
    }

    function testUpstreamPins() public view {
        checkPin("upstream/src/ISP1Verifier.sol", "9e918032a5aa799c1319b14b013154d6a40ca6e5f2267c9f540560abd7fd7689");
        checkPin(
            "upstream/src/v6.0.0/Groth16Verifier.sol",
            "6b3a34fe9db65b80d54283a98870c083c481e81c89a9cfc665d6477063dc7008"
        );
        checkPin(
            "upstream/src/v6.0.0/SP1VerifierGroth16.sol",
            "b02203b0252294db5981ad5b38cb217c39562c971d7b6e428eb535bfc6862e91"
        );
        checkPin(
            "upstream/src/v6.1.0/Groth16Verifier.sol",
            "01ab92508b9d56556ee247c7cb6b2ebd9c17835a4618896462b2a3a8708a50bf"
        );
        checkPin(
            "upstream/src/v6.1.0/SP1VerifierGroth16.sol",
            "48e1db5baca3b102242ebd88280b3689a088076688146cd0d98876f5dacb76d0"
        );
        checkPin(
            "test/vectors/upstream-groth16-fixture.json",
            "ee35af16543ee044e6a9600251cc0767ebc268d2bd7530b82fbdb2dbca4de799"
        );
    }
}
