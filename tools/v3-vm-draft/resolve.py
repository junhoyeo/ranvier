#!/usr/bin/env python3
"""Resolve workspace inheritance in a copied aptos-core crate manifest.

A [patch] overlay cannot inherit keys from the upstream workspace, so a
copied crate needs every `workspace = true` key replaced with the concrete
value from the pinned checkout's [workspace.package] / [workspace.dependencies].
Intra-repo path dependencies become git pins at the same pinned revision.

This draft resolver preserves normal and dev dependency inheritance,
including workspace dependency features. It is not used by the guest.
Bench sections are omitted; the output is not a qualified build graph.

Usage:
    resolve-workspace-inheritance.py <aptos-core-checkout> <copied-crate-dir>

Writes the resolved manifest to <copied-crate-dir>/Cargo.toml.
"""
import json
import sys
import tomllib

APTOS_GIT = "https://github.com/aptos-labs/aptos-core"
APTOS_REV = "e33e3c1b9e8c4780b488df66fed58ee990de8b16"

# Keys a dependent-side dependency spec may add on top of the workspace spec.
DEPENDENT_SIDE_KEYS = ("optional", "features", "package", "default-features")


def fmt(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return json.dumps(value)
    if isinstance(value, list):
        return "[" + ", ".join(fmt(v) for v in value) + "]"
    if isinstance(value, int):
        return str(value)
    raise ValueError(f"unformattable TOML value: {value!r}")


def fmt_spec(spec):
    return "{ " + ", ".join(f"{k} = {fmt(v)}" for k, v in spec.items()) + " }"


def resolve_dep(name, spec, ws_deps):
    if isinstance(spec, str):
        return {"version": spec}
    out = {}
    if spec.get("workspace"):
        ws = ws_deps[name]
        if isinstance(ws, str):
            out["version"] = ws
        elif "path" in ws:
            out.update({k: v for k, v in ws.items() if k != "path"})
            out["git"] = APTOS_GIT
            out["rev"] = APTOS_REV
        else:
            out.update(ws)
    else:
        out.update(spec)
    for key in DEPENDENT_SIDE_KEYS:
        if key in spec:
            if key == "features":
                merged = list(out.get("features", []))
                for f in spec["features"]:
                    if f not in merged:
                        merged.append(f)
                out["features"] = merged
            else:
                out[key] = spec[key]
    return out


def main():
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    checkout, crate_dir = sys.argv[1], sys.argv[2]

    with open(f"{checkout}/Cargo.toml", "rb") as fh:
        ws = tomllib.load(fh)
    ws_pkg = ws["workspace"]["package"]
    ws_deps = ws["workspace"]["dependencies"]

    with open(f"{crate_dir}/Cargo.toml", "rb") as fh:
        crate = tomllib.load(fh)

    pkg = dict(crate["package"])
    for key, value in ws_pkg.items():
        inherited = pkg.get(key)
        if isinstance(inherited, dict) and inherited.get("workspace") is True:
            pkg[key] = value

    lines = ["[package]"]
    for key in ("name", "description", "version", "authors", "edition",
                "homepage", "license", "publish", "repository", "rust-version"):
        if key in pkg:
            lines.append(f"{key} = {fmt(pkg[key])}")

    lines.append("")
    lines.append("[dependencies]")
    for name, spec in crate["dependencies"].items():
        lines.append(f"{name} = {fmt_spec(resolve_dep(name, spec, ws_deps))}")

    if "dev-dependencies" in crate:
        lines.append("")
        lines.append("[dev-dependencies]")
        for name, spec in crate["dev-dependencies"].items():
            lines.append(f"{name} = {fmt_spec(resolve_dep(name, spec, ws_deps))}")

    # Preserve any target-specific dependency tables verbatim (resolved).
    for table, entries in crate.get("target", {}).items():
        if not isinstance(entries, dict) or "dependencies" not in entries:
            continue
        lines.append("")
        lines.append(f"[target.{fmt(table)}.dependencies]")
        for name, spec in entries["dependencies"].items():
            lines.append(f"{name} = {fmt_spec(resolve_dep(name, spec, ws_deps))}")

    if "features" in crate:
        lines.append("")
        lines.append("[features]")
        for name, value in crate["features"].items():
            lines.append(f"{name} = {fmt(value)}")

    for example in crate.get("example", []):
        lines.append("")
        lines.append("[[example]]")
        for key, value in example.items():
            lines.append(f"{key} = {fmt(value)}")

    if "package" in crate and "metadata" in crate.get("package", {}):
        # [package.metadata.cargo-machete] ignored list: keep verbatim.
        meta = crate["package"]["metadata"]
        if "cargo-machete" in meta:
            lines.append("")
            lines.append("[package.metadata.cargo-machete]")
            for key, value in meta["cargo-machete"].items():
                lines.append(f"{key} = {fmt(value)}")

    lines.append("")
    with open(f"{crate_dir}/Cargo.toml", "w") as fh:
        fh.write("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
