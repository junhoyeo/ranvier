// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity 0.8.30;

/// The immutable historical deposit-record source the settlement wiring reads.
/// The deposit contract owns these records; a caller-supplied prefix is never
/// authority. `prefix(count)` returns the digest and cumulative rao of the
/// historical prefix at exactly `count` recorded deposits; the zero count
/// returns (0, 0). The refund identity of each deposit comes from the
/// authenticated depositor mapping, never caller choice.
///
/// A funded deployment must pin the exact records code identity as well as
/// `instance() ==` the pinned settlement instance.
interface ITaoDepositRecords {
    function instance() external view returns (bytes32);
    function prefix(uint64 count) external view returns (bytes32 digest, uint128 cumulativeRao);
}
