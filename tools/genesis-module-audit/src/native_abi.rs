// SPDX-License-Identifier: AGPL-3.0-or-later
//! Nominal native-function ABI comparison (issue #301), a defensive diagnostic.
//!
//! Compares the native function DECLARATIONS in the candidate genesis release
//! bundle with those in an independently anchored vendor bundle exported from
//! `aptos_cached_packages` at the pinned revision. A declaration is compared by
//! fully qualified id, visibility, entry flag, type parameter abilities, the
//! normalized parameter and return types, acquired resources and the presence
//! of access specifiers. Table indices are resolved to fully qualified Move
//! types.
//!
//! What this does NOT check: Rust native behavior, layout, gas, authority, or
//! struct definitions beyond their qualified names. Registration of native
//! names in the Rust tables of the post-genesis and genesis VM environments is
//! checked by the main audit (`ranvier-genesis-module-audit <parent> <bundle>
//! <profile>`), which only compares names. The two checks are complementary: a
//! declaration can be registered by name yet differ from the vendor signature.
//!
//! The comparison covers every native declaration in both bundles. A module
//! present in only one bundle that declares any native is drift, listed with
//! its native identities, exactly like a missing or extra native in a common
//! module. Pure-Move modules present in only one bundle are not ABI drift.
//! The pinned `move-binary-format` has no `normalized` module, so types are
//! spelled by `token` below.
use anyhow::{ensure, Context, Result};
use aptos_framework::ReleaseBundle;
use move_binary_format::{
    access::ModuleAccess,
    file_format::{CompiledModule, SignatureToken, StructHandleIndex},
};
use move_core_types::{
    ability::{Ability, AbilitySet},
    language_storage::ModuleId,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// SHA3-256 of the vendor `head.mrb` at aptos-core e33e3c1b, exported by a
/// separate exporter from `aptos_cached_packages`, not from the candidate.
const VENDOR_BUNDLE_SHA3: &str = include_str!("../vendor-head.sha3");

/// `0x1::vector` declares these natively, but the VM lowers them to bytecode.
/// They have no Rust registration, so they are tagged and the registered-name
/// audit exempts them.
pub const VM_LOWERED_VECTOR: [&str; 8] = [
    "empty",
    "length",
    "borrow",
    "borrow_mut",
    "push_back",
    "pop_back",
    "destroy_empty",
    "swap",
];

pub fn is_vm_lowered(id: &ModuleId, name: &str) -> bool {
    id.address() == &move_core_types::language_storage::CORE_CODE_ADDRESS
        && id.name().as_str() == "vector"
        && VM_LOWERED_VECTOR.contains(&name)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Decl {
    pub id: String,
    pub vm_lowered: bool,
    pub visibility: String,
    pub entry: bool,
    pub type_parameters: Vec<String>,
    pub parameters: Vec<String>,
    pub returns: Vec<String>,
    pub acquires: Vec<String>,
    pub has_access_specifiers: bool,
}

#[derive(Debug, Default)]
pub struct Natives {
    /// Every module id in the bundle.
    pub modules: BTreeSet<String>,
    /// Native declarations, keyed by fully qualified function id.
    pub natives: BTreeMap<String, Decl>,
    /// Module or native declaration ids seen more than once.
    pub duplicates: Vec<String>,
}

fn abilities(set: &AbilitySet) -> String {
    [
        (Ability::Copy, "copy"),
        (Ability::Drop, "drop"),
        (Ability::Store, "store"),
        (Ability::Key, "key"),
    ]
    .iter()
    .filter(|(a, _)| set.has_ability(*a))
    .map(|(_, n)| *n)
    .collect::<Vec<_>>()
    .join("+")
}

fn struct_name(module: &CompiledModule, index: StructHandleIndex) -> String {
    let handle = module.struct_handle_at(index);
    let owner = module.module_handle_at(handle.module);
    format!(
        "{}::{}::{}",
        module.address_identifier_at(owner.address).to_hex_literal(),
        module.identifier_at(owner.name),
        module.identifier_at(handle.name)
    )
}

fn list(module: &CompiledModule, tokens: &[SignatureToken]) -> String {
    tokens
        .iter()
        .map(|t| token(module, t))
        .collect::<Vec<_>>()
        .join(",")
}

/// Fully qualified, index-free spelling of a type.
pub fn token(module: &CompiledModule, t: &SignatureToken) -> String {
    use SignatureToken::*;
    match t {
        Bool => "bool".into(),
        U8 => "u8".into(),
        U16 => "u16".into(),
        U32 => "u32".into(),
        U64 => "u64".into(),
        U128 => "u128".into(),
        U256 => "u256".into(),
        I8 => "i8".into(),
        I16 => "i16".into(),
        I32 => "i32".into(),
        I64 => "i64".into(),
        I128 => "i128".into(),
        I256 => "i256".into(),
        Address => "address".into(),
        Signer => "signer".into(),
        Vector(inner) => format!("vector<{}>", token(module, inner)),
        Reference(inner) => format!("&{}", token(module, inner)),
        MutableReference(inner) => format!("&mut {}", token(module, inner)),
        TypeParameter(i) => format!("T{i}"),
        Struct(i) => struct_name(module, *i),
        StructInstantiation(i, args) => {
            format!("{}<{}>", struct_name(module, *i), list(module, args))
        }
        Function(args, results, set) => format!(
            "|{}|({}) has {}",
            list(module, args),
            list(module, results),
            abilities(set)
        ),
    }
}

fn qualified(id: &ModuleId) -> String {
    format!("{}::{}", id.address().to_hex_literal(), id.name())
}

/// Collect native declarations from deserialized modules.
pub fn collect(modules: &[CompiledModule]) -> Natives {
    let mut out = Natives::default();
    for module in modules {
        let module_id = module.self_id();
        let module_name = qualified(&module_id);
        if !out.modules.insert(module_name.clone()) {
            out.duplicates.push(format!("module {module_name}"));
        }
        for def in module.function_defs().iter().filter(|d| d.is_native()) {
            let handle = module.function_handle_at(def.function);
            let name = module.identifier_at(handle.name).as_str();
            let id = format!("{module_name}::{name}");
            let mut acquires: Vec<_> = def
                .acquires_global_resources
                .iter()
                .map(|s| struct_name(module, module.struct_def_at(*s).struct_handle))
                .collect();
            acquires.sort();
            let decl = Decl {
                id: id.clone(),
                vm_lowered: is_vm_lowered(&module_id, name),
                visibility: format!("{:?}", def.visibility),
                entry: def.is_entry,
                type_parameters: handle.type_parameters.iter().map(abilities).collect(),
                parameters: module
                    .signature_at(handle.parameters)
                    .0
                    .iter()
                    .map(|t| token(module, t))
                    .collect(),
                returns: module
                    .signature_at(handle.return_)
                    .0
                    .iter()
                    .map(|t| token(module, t))
                    .collect(),
                acquires,
                has_access_specifiers: handle.access_specifiers.is_some(),
            };
            if out.natives.insert(id.clone(), decl).is_some() {
                out.duplicates.push(format!("native {id}"));
            }
        }
    }
    out
}

#[derive(Debug, Serialize)]
pub struct Changed {
    pub id: String,
    pub candidate: Decl,
    pub vendor: Decl,
}

#[derive(Debug, Serialize)]
pub struct ModuleOnly {
    pub module: String,
    pub natives: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    /// True only when the comparison completed with no native declaration
    /// drift anywhere in either bundle.
    pub compatible: bool,
    pub candidate_modules: usize,
    pub vendor_modules: usize,
    pub common_modules: usize,
    pub compared_natives: usize,
    pub matched_natives: usize,
    pub vm_lowered_compared: usize,
    pub duplicates_in_candidate: Vec<String>,
    pub duplicates_in_vendor: Vec<String>,
    pub missing_in_candidate: Vec<Decl>,
    pub extra_in_candidate: Vec<Decl>,
    pub changed: Vec<Changed>,
    /// Modules only in the vendor bundle; any native in them is drift.
    pub vendor_only_modules: Vec<ModuleOnly>,
    /// Modules only in the candidate bundle; any native in them is drift.
    pub candidate_only_modules: Vec<ModuleOnly>,
}

fn module_of(id: &str) -> &str {
    id.rsplit_once("::").map_or(id, |(m, _)| m)
}

fn only(side: &Natives, other: &Natives) -> Vec<ModuleOnly> {
    side.modules
        .difference(&other.modules)
        .map(|m| ModuleOnly {
            module: m.clone(),
            natives: side
                .natives
                .keys()
                .filter(|id| module_of(id) == m)
                .cloned()
                .collect(),
        })
        .collect()
}

pub fn compare(candidate: &Natives, vendor: &Natives) -> Report {
    let common_modules = candidate.modules.intersection(&vendor.modules).count();
    let mut report = Report {
        compatible: false,
        candidate_modules: candidate.modules.len(),
        vendor_modules: vendor.modules.len(),
        common_modules,
        compared_natives: 0,
        matched_natives: 0,
        vm_lowered_compared: 0,
        duplicates_in_candidate: candidate.duplicates.clone(),
        duplicates_in_vendor: vendor.duplicates.clone(),
        missing_in_candidate: vec![],
        extra_in_candidate: vec![],
        changed: vec![],
        vendor_only_modules: only(vendor, candidate),
        candidate_only_modules: only(candidate, vendor),
    };
    let ids: BTreeSet<_> = candidate
        .natives
        .keys()
        .chain(vendor.natives.keys())
        .collect();
    for id in ids {
        report.compared_natives += 1;
        match (candidate.natives.get(id), vendor.natives.get(id)) {
            (Some(c), Some(v)) if c == v => {
                report.matched_natives += 1;
                report.vm_lowered_compared += usize::from(c.vm_lowered);
            }
            (Some(c), Some(v)) => report.changed.push(Changed {
                id: id.clone(),
                candidate: c.clone(),
                vendor: v.clone(),
            }),
            (Some(c), None) => report.extra_in_candidate.push(c.clone()),
            (None, Some(v)) => report.missing_in_candidate.push(v.clone()),
            (None, None) => unreachable!("id comes from one of the maps"),
        }
    }
    report.compatible = report.compared_natives > 0
        && report.duplicates_in_candidate.is_empty()
        && report.duplicates_in_vendor.is_empty()
        && report.missing_in_candidate.is_empty()
        && report.extra_in_candidate.is_empty()
        && report.changed.is_empty();
    report
}

fn modules_of(bytes: &[u8], what: &str) -> Result<Vec<CompiledModule>> {
    let bundle: ReleaseBundle = bcs::from_bytes(bytes).with_context(|| format!("{what} bundle"))?;
    ensure!(
        bcs::to_bytes(&bundle)? == bytes,
        "noncanonical {what} release bundle"
    );
    let config = move_binary_format::deserializer::DeserializerConfig::default();
    bundle
        .code()
        .into_iter()
        .map(|code| {
            CompiledModule::deserialize_with_config(code, &config)
                .map_err(|e| anyhow::anyhow!("{what} bundle deserialization: {e:?}"))
        })
        .collect()
}

/// `compare-native-abi CANDIDATE_BUNDLE_BCS VENDOR_HEAD_BUNDLE_BCS`. Both
/// inputs must match their pinned SHA3-256 before anything is parsed. Prints
/// the JSON report and returns whether the check was compatible.
pub fn run(
    candidate_bytes: &[u8],
    vendor_bytes: &[u8],
    candidate_sha3: &str,
    sha3: impl Fn(&[u8]) -> String,
) -> Result<bool> {
    ensure!(
        sha3(candidate_bytes) == candidate_sha3,
        "unexpected candidate bundle bytes"
    );
    ensure!(
        sha3(vendor_bytes) == VENDOR_BUNDLE_SHA3.trim_end(),
        "unexpected vendor bundle bytes"
    );
    let candidate = collect(&modules_of(candidate_bytes, "candidate")?);
    let vendor = collect(&modules_of(vendor_bytes, "vendor")?);
    let report = compare(&candidate, &vendor);
    let compatible = report.compatible;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "status": "NATIVE_ABI_DECLARATION_DRIFT_CHECK_NOT_A_CERTIFICATE",
            "candidate_bundle_sha3_256": candidate_sha3,
            "vendor_bundle_sha3_256": VENDOR_BUNDLE_SHA3.trim_end(),
            "report": report,
            "checked": [
                "Every native declaration in both bundles: qualified id, visibility, entry flag, type parameter abilities, normalized parameter and return types, acquired resources, presence of access specifiers.",
                "Missing, extra, changed and duplicate declarations, and any native in a module present in only one bundle, are failures. Pure-Move one-sided modules are not."
            ],
            "not_checked": [
                "Rust native behavior, layout, gas or authority.",
                "Struct definitions beyond qualified names; access specifier contents.",
                "Registration of names in the Rust tables: that is the main audit, which compares names only.",
                "The vector declarations tagged vm_lowered are lowered to bytecode by the VM; they have no Rust registration and are compared as declarations only."
            ]
        }))?
    );
    Ok(compatible)
}

#[cfg(test)]
mod tests {
    use super::*;
    use move_binary_format::file_format::{
        empty_module, CodeUnit, FunctionDefinition, FunctionHandle, ModuleHandle, Signature,
        StructHandle, StructTypeParameter, Visibility,
    };
    use move_core_types::{account_address::AccountAddress, identifier::Identifier};

    struct Spec {
        module: &'static str,
        function: &'static str,
        type_parameters: Vec<AbilitySet>,
        parameters: Vec<SignatureToken>,
        returns: Vec<SignatureToken>,
        native: bool,
    }

    fn spec(module: &'static str, function: &'static str) -> Spec {
        Spec {
            module,
            function,
            type_parameters: vec![],
            parameters: vec![SignatureToken::U64],
            returns: vec![SignatureToken::Bool],
            native: true,
        }
    }

    fn build(s: &Spec) -> CompiledModule {
        let mut m = empty_module();
        m.address_identifiers[0] = AccountAddress::ONE;
        m.identifiers[0] = Identifier::new(s.module).unwrap();
        m.identifiers.push(Identifier::new(s.function).unwrap());
        m.signatures.push(Signature(s.parameters.clone()));
        m.signatures.push(Signature(s.returns.clone()));
        m.function_handles.push(FunctionHandle {
            module: m.self_module_handle_idx,
            name: move_binary_format::file_format::IdentifierIndex(1),
            parameters: move_binary_format::file_format::SignatureIndex(1),
            return_: move_binary_format::file_format::SignatureIndex(2),
            type_parameters: s.type_parameters.clone(),
            access_specifiers: None,
            attributes: vec![],
        });
        m.function_defs.push(FunctionDefinition {
            function: move_binary_format::file_format::FunctionHandleIndex(0),
            visibility: Visibility::Public,
            is_entry: false,
            acquires_global_resources: vec![],
            code: (!s.native).then(|| CodeUnit {
                locals: move_binary_format::file_format::SignatureIndex(0),
                code: vec![move_binary_format::file_format::Bytecode::Ret],
            }),
        });
        m
    }

    fn natives(specs: &[Spec]) -> Natives {
        collect(&specs.iter().map(build).collect::<Vec<_>>())
    }

    #[test]
    fn identical_declarations_are_compatible() {
        let r = compare(&natives(&[spec("m", "f")]), &natives(&[spec("m", "f")]));
        assert!(r.compatible, "{r:?}");
        assert_eq!((r.compared_natives, r.matched_natives), (1, 1));
    }

    #[test]
    fn same_name_with_different_signature_is_changed() {
        let vendor = natives(&[spec("m", "f")]);
        let variants: Vec<(&str, Box<dyn Fn(&mut Spec)>)> = vec![
            (
                "parameter",
                Box::new(|s| s.parameters = vec![SignatureToken::U128]),
            ),
            (
                "reference",
                Box::new(|s| {
                    s.parameters = vec![SignatureToken::Reference(Box::new(SignatureToken::U64))]
                }),
            ),
            (
                "mutable reference",
                Box::new(|s| {
                    s.parameters = vec![SignatureToken::MutableReference(Box::new(
                        SignatureToken::U64,
                    ))]
                }),
            ),
            ("return", Box::new(|s| s.returns = vec![SignatureToken::U8])),
            ("return arity", Box::new(|s| s.returns = vec![])),
            (
                "generic bound",
                Box::new(|s| {
                    s.type_parameters = vec![AbilitySet::EMPTY | Ability::Copy];
                }),
            ),
        ];
        for (what, mutate) in variants {
            let mut s = spec("m", "f");
            if what == "generic bound" {
                let mut base = spec("m", "f");
                base.type_parameters = vec![AbilitySet::EMPTY];
                let vendor = natives(&[base]);
                mutate(&mut s);
                let r = compare(&natives(&[s]), &vendor);
                assert!(!r.compatible && r.changed.len() == 1, "{what}");
                continue;
            }
            mutate(&mut s);
            let r = compare(&natives(&[s]), &vendor);
            assert!(!r.compatible, "{what}");
            assert_eq!(r.changed.len(), 1, "{what}");
            assert_eq!(r.matched_natives, 0, "{what}");
        }
    }

    #[test]
    fn missing_and_extra_declarations_fail_in_common_modules() {
        let mut two = build(&spec("m", "f"));
        let other = build(&spec("m", "g"));
        two.identifiers.push(Identifier::new("g").unwrap());
        let mut handle = other.function_handles[0].clone();
        handle.name = move_binary_format::file_format::IdentifierIndex(2);
        two.function_handles.push(handle);
        let mut def = other.function_defs[0].clone();
        def.function = move_binary_format::file_format::FunctionHandleIndex(1);
        two.function_defs.push(def);
        let both = collect(&[two]);
        let one = natives(&[spec("m", "f")]);
        let r = compare(&both, &one);
        assert!(!r.compatible && r.extra_in_candidate.len() == 1);
        let r = compare(&one, &both);
        assert!(!r.compatible && r.missing_in_candidate.len() == 1);
    }

    #[test]
    fn native_in_a_one_sided_module_is_drift() {
        let both = natives(&[spec("m", "f")]);
        let candidate = natives(&[spec("m", "f"), spec("candidate_only", "x")]);
        let vendor = natives(&[spec("m", "f"), spec("vendor_only", "y")]);
        let r = compare(&candidate, &both);
        assert!(!r.compatible);
        assert_eq!(
            r.candidate_only_modules[0].natives,
            ["0x1::candidate_only::x"]
        );
        let r = compare(&both, &vendor);
        assert!(!r.compatible);
        assert_eq!(r.vendor_only_modules[0].natives, ["0x1::vendor_only::y"]);
        assert_eq!(r.missing_in_candidate[0].id, "0x1::vendor_only::y");
        assert_eq!(r.compared_natives, 2);
    }

    #[test]
    fn pure_move_one_sided_module_is_not_drift() {
        let mut pure = spec("pure_only", "f");
        pure.native = false;
        let r = compare(
            &natives(&[spec("m", "f"), pure]),
            &natives(&[spec("m", "f")]),
        );
        assert!(r.compatible, "{r:?}");
        assert_eq!(r.candidate_only_modules.len(), 1);
    }

    #[test]
    fn nothing_compared_is_not_compatible() {
        let r = compare(&natives(&[spec("a", "f")]), &natives(&[spec("b", "f")]));
        assert!(!r.compatible);
    }

    #[test]
    fn duplicates_and_nonnative_changes_fail_closed() {
        let m = build(&spec("m", "f"));
        let r = compare(&collect(&[m.clone(), m]), &natives(&[spec("m", "f")]));
        assert!(!r.compatible && !r.duplicates_in_candidate.is_empty());
        let mut body = spec("m", "f");
        body.native = false;
        let r = compare(&natives(&[body]), &natives(&[spec("m", "f")]));
        assert!(
            !r.compatible,
            "a native declaration replaced by a body must not match"
        );
    }

    #[test]
    fn struct_types_resolve_to_qualified_names() {
        let mut s = spec("m", "f");
        s.parameters = vec![SignatureToken::StructInstantiation(
            StructHandleIndex(0),
            vec![SignatureToken::Vector(Box::new(SignatureToken::Address))],
        )];
        let mut m = build(&s);
        m.identifiers.push(Identifier::new("S").unwrap());
        m.struct_handles.push(StructHandle {
            module: m.self_module_handle_idx,
            name: move_binary_format::file_format::IdentifierIndex(2),
            abilities: AbilitySet::EMPTY,
            type_parameters: vec![StructTypeParameter {
                constraints: AbilitySet::EMPTY,
                is_phantom: false,
            }],
        });
        let _ = ModuleHandle {
            address: move_binary_format::file_format::AddressIdentifierIndex(0),
            name: move_binary_format::file_format::IdentifierIndex(0),
        };
        let n = collect(&[m]);
        assert_eq!(
            n.natives["0x1::m::f"].parameters,
            ["0x1::m::S<vector<address>>"]
        );
    }

    #[test]
    fn vector_lowered_names_are_tagged() {
        let id = ModuleId::new(
            move_core_types::language_storage::CORE_CODE_ADDRESS,
            Identifier::new("vector").unwrap(),
        );
        assert!(is_vm_lowered(&id, "push_back"));
        assert!(!is_vm_lowered(&id, "reverse"));
        let other: ModuleId = "0x1::m".parse().unwrap();
        assert!(!is_vm_lowered(&other, "push_back"));
    }
}
