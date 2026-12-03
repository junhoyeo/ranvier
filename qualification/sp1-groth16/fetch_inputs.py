"""Fetch only the four pinned public files needed for the local Foundry control."""

from hashlib import sha256
from pathlib import Path
from urllib.request import urlopen

CONTRACTS = (
    "https://raw.githubusercontent.com/succinctlabs/sp1-contracts/"
    "d3629729c3216eb51bd4859d027a8eb729399fa4/contracts/"
)
FIXTURES = (
    "https://raw.githubusercontent.com/succinctlabs/sp1-project-template/"
    "d1b0924587efd7f4b6c2797d6fdd8282da71d088/contracts/src/fixtures/"
)
FILES = (
    (CONTRACTS, "src/ISP1Verifier.sol", "9e918032a5aa799c1319b14b013154d6a40ca6e5f2267c9f540560abd7fd7689"),
    (CONTRACTS, "src/v6.0.0/Groth16Verifier.sol", "6b3a34fe9db65b80d54283a98870c083c481e81c89a9cfc665d6477063dc7008"),
    (CONTRACTS, "src/v6.0.0/SP1VerifierGroth16.sol", "b02203b0252294db5981ad5b38cb217c39562c971d7b6e428eb535bfc6862e91"),
    (FIXTURES, "groth16-fixture.json", "ee35af16543ee044e6a9600251cc0767ebc268d2bd7530b82fbdb2dbca4de799"),
)


def main():
    for base, name, expected in FILES:
        path = Path(__file__).resolve().parent / "inputs" / name
        if path.exists():
            data = path.read_bytes()
        else:
            with urlopen(base + name, timeout=30) as response:
                data = response.read()
        if sha256(data).hexdigest() != expected:
            raise SystemExit(f"SHA-256 mismatch: {name}")
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        print(f"{expected}  {name}")


if __name__ == "__main__":
    main()
