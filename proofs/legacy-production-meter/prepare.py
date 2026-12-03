#!/usr/bin/env python3
"""Materialize the pinned meter. Unsupported output/fee APIs are absent, not stubs."""
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
PIN = "e33e3c1b9e8c4780b488df66fed58ee990de8b16"
if len(sys.argv) != 2:
    sys.exit("usage: python3 prepare.py APTOS_CORE")
subprocess.run([sys.executable, HERE.parent / "signer-native-factory/prepare.py", sys.argv[1]], check=True)


def read(path):
    return subprocess.check_output(["git", "-C", sys.argv[1], "show", f"{PIN}:aptos-move/{path}"], text=True)


def emit(name, code):
    dest = HERE / "src/upstream" / name
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        if dest.read_text() != code:
            sys.exit(f"refusing to replace modified file {dest}")
    else:
        dest.write_text(code)


def cut(text, start, end, replacement=""):
    a, b = text.index(start), text.index(end, text.index(start) + len(start))
    return text[:a] + replacement + text[b:]


def replace(text, old, new):
    assert text.count(old) == 1, old
    return text.replace(old, new)


# Only Aptos-level output/settlement callbacks use host types. Keep every Move,
# native, dependency, memory and algebra callback including limit enforcement.
algebra = read("aptos-gas-meter/src/algebra.rs")
emit("algebra.rs", replace(algebra, "use aptos_logger::error;", "use std::eprintln as error;"))
meter = read("aptos-gas-meter/src/meter.rs")
meter = cut(meter, "use aptos_types::{", "use move_binary_format")
emit("meter.rs", cut(meter, "    fn charge_io_gas_for_event", "    fn charge_intrinsic_gas_for_transaction"))
traits = read("aptos-gas-meter/src/traits.rs")
traits = cut(traits, "use aptos_gas_schedule::", "use move_binary_format", "use aptos_gas_schedule::VMGasParameters;\nuse crate::storage::{io_pricing::IoPricing, space_pricing::DiskSpacePricing, StorageGasParameters};\n")
emit("traits.rs", cut(traits, "    /// Charges IO gas for an emitted event.", "    // Below are getters"))
mem = read("aptos-memory-usage-tracker/src/lib.rs")
mem = cut(mem, "use aptos_types::{", "use move_binary_format", "use move_core_types::language_storage::CORE_CODE_ADDRESS;\n")
emit("memory.rs", cut(mem, "        fn charge_io_gas_for_event", "        fn charge_storage_fee"))

resolver = read("aptos-vm-types/src/resolver.rs")
emit("resolver.rs", cut(resolver, "use aptos_aggregator", "/// Allows requesting").split("/// Allows to query resources")[0])
storage = "aptos-vm-types/src/storage/"
cfg = read(storage + "change_set_configs.rs")
cfg = cut(cfg, "use crate::change_set", "#[derive", "use aptos_gas_schedule::AptosGasParameters;\n")
emit("change_set_configs.rs", cfg.split("    pub fn check_change_set")[0] + "}\n")
space = read(storage + "space_pricing.rs")
space = cut(space, "use crate::change_set", "#[derive(Clone, Debug)]", "use ranvier_native_config::on_chain_config::Features;\n")
emit("space_pricing.rs", space.split("    /// Calculates the storage fee")[0] + "}\n")
# IoPricingV4 is selected by the pin at version >=12. Exclude other versions
# at the public constructor; retain its full read pricing (including page rounding).
io = read(storage + "io_pricing.rs")
assert "12.. => V4(IoPricingV4)" in io
io = cut(io, "use aptos_types::{", "use move_core_types")
io = cut(io, "#[derive(Clone, Debug)]", "#[derive(Debug, Clone)]\npub struct IoPricingV4;")
io = cut(io, "    fn io_gas_per_write", "#[derive(Clone, Debug)]\npub enum IoPricing", "}\n")
io = cut(io, "    V1(IoPricingV1)", "    V4(IoPricingV4)")
io = cut(io, "    pub fn new(", "    pub fn calculate_read_gas")
io = cut(io, "            V1(v1) =>", "            V4(v4)")
io = replace(io, "Either::Right(Either::Right(v4.calculate_read_gas(bytes_loaded)))", "v4.calculate_read_gas(bytes_loaded)")
emit("io_pricing.rs", io.split("    pub fn io_gas_per_event")[0] + "}\n")
factory = read("aptos-vm/src/gas.rs")
factory = cut(factory, "use crate::{", "/// Gas meter used in the production", "use crate::{memory::MemoryTrackedGasMeter, StandardGasAlgebra, StandardGasMeter, storage::StorageGasParameters, resolver::BlockSynchronizationKillSwitch};\nuse aptos_gas_schedule::VMGasParameters;\nuse aptos_gas_algebra::Gas;\n")
emit("factory.rs", factory.split("pub(crate) fn check_gas")[0])
