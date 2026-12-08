// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {HashExecutionProbe} from "../src/HashExecutionProbe.sol";

contract HashExecutionProbeTest {
    function testHashes() external {
        HashExecutionProbe probe = new HashExecutionProbe();
        bytes memory input = hex"616263";
        (bytes32 k, uint256 kg) = probe.keccakProbe(input);
        (bytes32 s, uint256 sg) = probe.sha256Probe(input);
        require(k == keccak256(input) && s == sha256(input), "wrong digest");
        require(kg > 0 && sg > 0 && probe.baseline(input) > 0, "missing gas delta");
    }
}
