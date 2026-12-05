// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.20;

/// Test-only: report the gas delta around a real static call, including call overhead.
contract CallMeter {
    function measure(address target, bytes memory callData) external view returns (uint256) {
        uint256 beforeCall = gasleft();
        (bool ok,) = target.staticcall(callData);
        uint256 used = beforeCall - gasleft();
        require(ok, "verification failed");
        return used;
    }
}
