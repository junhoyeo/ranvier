// SPDX-License-Identifier: AGPL-3.0-or-later
//! Read a built default Ranvier package as `0x1::code::publish_package_txn` arguments.
use anyhow::{bail, ensure, Context, Result};
use aptos_framework::natives::code::PackageMetadata;
use move_core_types::identifier::Identifier;
use std::{collections::BTreeSet, fs, path::Path};

/// Metadata bytes and module bytecode, one entry per module in metadata order.
pub struct PackageBundle {
    pub metadata: Vec<u8>,
    pub modules: Vec<Vec<u8>>,
}

pub fn read_package(package: &Path) -> Result<PackageBundle> {
    let metadata = fs::read(package.join("package-metadata.bcs"))?;
    let parsed: PackageMetadata = bcs::from_bytes(&metadata).context("package-metadata.bcs")?;
    let dir = package.join("bytecode_modules");
    let mut on_disk = BTreeSet::new();
    for entry in fs::read_dir(&dir).with_context(|| dir.display().to_string())? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name();
        let name = name
            .to_str()
            .with_context(|| format!("non-UTF-8 file name {name:?}"))?;
        if let Some(stem) = name.strip_suffix(".mv") {
            on_disk.insert(stem.to_owned());
        }
    }
    let mut seen = BTreeSet::new();
    let mut modules = Vec::new();
    for module in &parsed.modules {
        ensure!(
            Identifier::is_valid(&module.name),
            "invalid module name in metadata: {:?}",
            module.name
        );
        ensure!(
            seen.insert(module.name.as_str()),
            "duplicate module in metadata: {}",
            module.name
        );
        ensure!(
            on_disk.contains(&module.name),
            "metadata module {} has no bytecode_modules/{}.mv",
            module.name,
            module.name
        );
        modules.push(fs::read(dir.join(format!("{}.mv", module.name)))?);
    }
    if let Some(extra) = on_disk.iter().find(|n| !seen.contains(n.as_str())) {
        bail!("bytecode_modules/{extra}.mv is not listed in package metadata");
    }
    Ok(PackageBundle { metadata, modules })
}

#[cfg(test)]
mod tests {
    use super::*;
    use aptos_framework::natives::code::{ModuleMetadata, UpgradePolicy};

    fn package(names: &[&str], files: &[&str]) -> tempdir::Dir {
        let dir = tempdir::Dir::new();
        let metadata = PackageMetadata {
            name: "T".to_owned(),
            upgrade_policy: UpgradePolicy::compat(),
            upgrade_number: 0,
            source_digest: String::new(),
            manifest: vec![],
            modules: names
                .iter()
                .map(|n| ModuleMetadata {
                    name: (*n).to_owned(),
                    source: vec![],
                    source_map: vec![],
                    extension: None,
                })
                .collect(),
            deps: vec![],
            extension: None,
        };
        fs::write(
            dir.0.join("package-metadata.bcs"),
            bcs::to_bytes(&metadata).unwrap(),
        )
        .unwrap();
        fs::create_dir(dir.0.join("bytecode_modules")).unwrap();
        for f in files {
            fs::write(dir.0.join(format!("bytecode_modules/{f}.mv")), f.as_bytes()).unwrap();
        }
        dir
    }

    mod tempdir {
        pub struct Dir(pub std::path::PathBuf);
        impl Dir {
            pub fn new() -> Self {
                let path = std::env::temp_dir().join(format!(
                    "ranvier-default-package-{}-{:?}",
                    std::process::id(),
                    std::thread::current().id()
                ));
                let _ = std::fs::remove_dir_all(&path);
                std::fs::create_dir_all(&path).unwrap();
                Self(path)
            }
        }
        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }

    #[test]
    fn keeps_metadata_order() {
        let dir = package(&["b", "a"], &["a", "b"]);
        let bundle = read_package(&dir.0).unwrap();
        assert_eq!(bundle.modules, vec![b"b".to_vec(), b"a".to_vec()]);
    }

    #[test]
    fn rejects_missing_duplicate_extra_and_invalid() {
        for (names, files, text) in [
            (&["a", "b"][..], &["a"][..], "no bytecode_modules/b.mv"),
            (&["a", "a"], &["a"], "duplicate"),
            (&["a"], &["a", "b"], "not listed"),
            (&["../a"], &["a"], "invalid module name"),
        ] {
            let dir = package(names, files);
            let err = read_package(&dir.0).err().unwrap().to_string();
            assert!(err.contains(text), "{err}");
        }
    }
}
