"""Cross-check the frozen chain-184 wire bytes. The Rust test validates typed BCS and the actual state root."""

from hashlib import sha3_256
from pathlib import Path

HERE = Path(__file__).resolve().parent


def h(data):
    return sha3_256(data).digest()


def sequence_length(n):
    out = bytearray()
    while n >= 128:
        out.append((n & 127) | 128)
        n >>= 7
    return bytes(out) + bytes([n])


def main():
    # Byte inputs (not ASCII hex). Values measured in the chain-184 native run.
    holding = bytes.fromhex(
        "14732031863ebd5cb0da03c2d7225bba2aa6b854a6eb338c75596fd2ebba676d"
    )
    gas = bytes.fromhex(
        "55ac7ee133effe7a0072e93301aee3be5a1adc6b0ee778b5ae8f838434219bbc"
    )
    features = bytes.fromhex(
        "20573a13d25d9d4c14a5123bc441a26d0601c645220abe422000a555c0d6b316"
    )
    genesis = bytes.fromhex(
        "6b850daede54a69fbaeb15739c1c332183fb6769b53e003fd10be876a963ee26"
    )
    framework = bytes.fromhex(
        "1f6d96bafcb1d187fd16239cfe130f5cd7f3743cef08a96c89d65f6f6f91bebf"
    )
    modules = bytes.fromhex(
        "60e21b193bc4df2b91137043ce292420637fe8b4e38435c43e1e4bb812e0956a"
    )
    aptos = bytes.fromhex("e33e3c1b9e8c4780b488df66fed58ee990de8b16")
    fee = h(
        b"ranvier/qualification/chain184/fee/v1\0"
        + b"rao/holding-transfer/no-refunds/storage-principal-included/v1\0"
        + holding
        + gas
        + features
    )
    spec = h(
        b"ranvier/qualification/chain184/execution/v1\0"
        + b"local-only/signed-payment/serial/no-fallback/feature36-off/v1\0"
        + bytes([184])
        + aptos
        + genesis
        + framework
        + modules
        + fee
    )
    assert (
        fee.hex() == "ce8f2b6be45ebbbaebe4a78881c5f0650e4280df806102db640fe2843a797495"
        and spec.hex()
        == "97859ba1b9dae51c4f91dd8e63da729aae320256aeb4439b7a584b6d94f57962"
    )
    signed = (HERE / "signed.bcs").read_bytes()
    assert (
        signed[:1] == b"\x02"
        and h(signed).hex()
        == "6991b647291b5f9ea6718eb83dc2c71ba6ab9a761d4cb544afead8cfa82fb872"
    )
    # The two #173 PaymentEffect.signed_sha3 values identify each transaction
    # without relying on the Rust encoder for the transaction boundary.
    ids = [
        "ccf3399625dc6464b71dea1df604e5b03ab83169448fea1c65a641c486ed3663",
        "916e7d73cca9d7e1cd0d098d755d188e52ac71c659be6fa78bd9ad54b52dc055",
    ]
    splits = [
        i
        for i in range(1, len(signed))
        if h(signed[1:i]).hex() == ids[0] and h(signed[i:]).hex() == ids[1]
    ]
    assert len(splits) == 1
    txs = [signed[1 : splits[0]], signed[splits[0] :]]
    identity = spec.hex().encode("ascii")
    root = bytes.fromhex(
        "9b6b22ed7cb0a9b4e423a27b9638139062747834ce159d64df923ffbbaf85917"
    )
    prefix = (
        b"RVLBAT01"
        + sequence_length(len(identity))
        + identity
        + bytes([184])
        + (7).to_bytes(8, "little")
        + root
        + sequence_length(len(txs))
    )
    envelope = prefix + b"".join(sequence_length(len(tx)) + tx for tx in txs)
    assert envelope == (HERE / "payment.bcs").read_bytes()
    assert (
        h(envelope).hex()
        == "11aed0c66e10160caee6a143cfe17a976c94026d3147718376e9da3d6907b8a6"
    )
    print(
        f"{len(txs)} signed inputs, {len(envelope)} envelope bytes, ordered_inputs={h(envelope).hex()}"
    )


if __name__ == "__main__":
    main()
