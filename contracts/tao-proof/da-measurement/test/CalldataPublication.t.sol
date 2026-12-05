// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

import {CalldataPublication} from "../src/CalldataPublication.sol";

interface Vm {
    function readFileBinary(string calldata path) external view returns (bytes memory);
}

contract CalldataPublicationTest {
    Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    event log_named_uint(string key, uint256 val);

    function testSignedBatch() external {
        bytes memory batch = vm.readFileBinary("../../../fixtures/chain184-payment-envelope/signed.bcs");
        require(batch.length == 871 && uint8(batch[0]) == 2, "fixture changed");
        require(sha256(batch) == 0x0a205f72cc49f074d794dab17adf5b893eac8aeca43da189f4ec1b0aa9f7fd33, "fixture hash");
        CalldataPublication publisher = new CalldataPublication();
        measure(publisher, abi.encodeCall(CalldataPublication.publishKeccak, (batch)));
        measure(publisher, abi.encodeCall(CalldataPublication.publishSha256, (batch)));
    }

    function measure(CalldataPublication publisher, bytes memory callData) internal {
        uint256 zeros;
        for (uint256 i; i < callData.length; ++i) {
            if (callData[i] == 0) ++zeros;
        }
        uint256 dataGas = zeros * 4 + (callData.length - zeros) * 16;
        uint256 beforeCall = gasleft();
        (bool ok,) = address(publisher).call(callData);
        uint256 callGas = beforeCall - gasleft();
        require(ok, "publication failed");
        emit log_named_uint("transactions", 2);
        emit log_named_uint("batch bytes", 871);
        emit log_named_uint("ABI calldata bytes", callData.length);
        emit log_named_uint("calldata zero bytes", zeros);
        emit log_named_uint("calldata nonzero bytes", callData.length - zeros);
        emit log_named_uint("Ethereum 4/16 calldata gas (calculated)", dataGas);
        emit log_named_uint("EVM internal CALL gas (not receipt gas)", callGas);
    }
}
