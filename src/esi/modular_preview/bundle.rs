//! Preserve the saved evidence that reconstructs a typed modular decoder.
use super::audit::{Sources, Verification, inspect};
use crate::{
    comparison_bundle::{FileStamp, copy_checked, json_bytes, require_entry, write_new},
    input_group::read_json,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

const COMPLETION: &str = "bundle.json";
const PROFILE: &str = "profile.json";
const ESI: &str = "device.esi.xml";
const REQUEST: &str = "expected-layout.json";
const RUN_REPORT: &str = "run-report.json";
const INVENTORY: &str = "module-inventory.json";
const MAX_RECEIPT_BYTES: u64 = 16 * 1024;

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    schema: u32,
    scope: String,
    device_index: Option<usize>,
    profile: FileStamp,
    esi: FileStamp,
    layout_request: FileStamp,
    run_report: FileStamp,
    module_inventory: Option<FileStamp>,
}

impl Receipt {
    fn entries(&self) -> impl Iterator<Item = (&'static str, &FileStamp)> {
        [
            (PROFILE, Some(&self.profile)),
            (ESI, Some(&self.esi)),
            (REQUEST, Some(&self.layout_request)),
            (RUN_REPORT, Some(&self.run_report)),
            (INVENTORY, self.module_inventory.as_ref()),
        ]
        .into_iter()
        .filter_map(|(name, stamp)| stamp.map(|stamp| (name, stamp)))
    }
}

#[derive(Debug, Serialize)]
pub struct VerifiedBundle {
    directory: PathBuf,
    receipt_sha256: String,
    receipt: Receipt,
    verification: Verification,
}

pub fn create(profile: &Path, sources: Sources<'_>, output: &Path) -> Result<Receipt> {
    let directory =
        std::path::absolute(output).context("resolve modular decoder bundle directory")?;
    let (receipt, _) = check_sources(profile, &sources)?;
    fs::create_dir(&directory)
        .with_context(|| format!("create new bundle directory {}", directory.display()))?;
    (|| -> Result<()> {
        let stop = AtomicBool::new(false);
        for (source, (name, stamp)) in paths(profile, &sources).zip(receipt.entries()) {
            copy_checked(
                source,
                &directory.join(name),
                stamp.bytes,
                &stamp.sha256,
                &stop,
            )
            .with_context(|| format!("archive {name}"))?;
        }
        write_new(&directory.join(COMPLETION), &json_bytes(&receipt)?)
    })()
    .with_context(|| {
        format!(
            "modular decoder bundle did not complete in {}",
            directory.display()
        )
    })?;
    Ok(receipt)
}

pub fn verify(directory: &Path) -> Result<VerifiedBundle> {
    let directory =
        std::path::absolute(directory).context("resolve modular decoder bundle directory")?;
    require_entry(&directory, true)?;
    let manifest = directory.join(COMPLETION);
    require_entry(&manifest, false)?;
    let (receipt, raw): (Receipt, _) = read_json(&manifest, MAX_RECEIPT_BYTES)?;
    ensure!(
        receipt.schema == 1 && receipt.scope == "saved_typed_modular_decoder_bundle",
        "expected a schema 1 typed modular decoder bundle"
    );
    for (name, stamp) in receipt.entries() {
        let file = directory.join(name);
        require_entry(&file, false)?;
        ensure!(
            fs::metadata(&file)?.len() == stamp.bytes,
            "bundle size differs for {name}"
        );
    }
    let inventory = directory.join(INVENTORY);
    let (observed, verification) = check_sources(
        &directory.join(PROFILE),
        &Sources {
            esi: &directory.join(ESI),
            device: receipt.device_index,
            request: &directory.join(REQUEST),
            run_report: &directory.join(RUN_REPORT),
            inventory: receipt
                .module_inventory
                .as_ref()
                .map(|_| inventory.as_path()),
        },
    )?;
    ensure!(
        receipt == observed,
        "bundle SHA-256 or file length differs from reconstructed evidence"
    );
    Ok(VerifiedBundle {
        directory,
        receipt_sha256: hex::encode(Sha256::digest(raw)),
        receipt,
        verification,
    })
}

fn paths<'a>(profile: &'a Path, sources: &Sources<'a>) -> impl Iterator<Item = &'a Path> {
    [
        Some(profile),
        Some(sources.esi),
        Some(sources.request),
        Some(sources.run_report),
        sources.inventory,
    ]
    .into_iter()
    .flatten()
}

fn check_sources(profile: &Path, sources: &Sources<'_>) -> Result<(Receipt, Verification)> {
    for path in paths(profile, sources) {
        require_entry(path, false)?;
    }
    let (saved, verification) = inspect(profile, sources)?;
    verification
        .require_verified()
        .context("verify modular decoder evidence")?;
    let source = saved
        .modular_decoder
        .as_ref()
        .context("missing modular decoder provenance")?;
    let layout = source
        .typed_layout
        .as_ref()
        .context("missing typed module layout")?;
    let esi = saved.esi.as_ref().context("missing ESI provenance")?;
    let inventory = sources
        .inventory
        .zip(source.module_inventory.as_ref())
        .map(|(path, inventory)| FileStamp::observed(path, &inventory.sha256))
        .transpose()?;
    let receipt = Receipt {
        schema: 1,
        scope: "saved_typed_modular_decoder_bundle".into(),
        device_index: sources.device,
        profile: FileStamp::observed(profile, &verification.profile_sha256)?,
        esi: FileStamp::observed(sources.esi, &esi.sha256)?,
        layout_request: FileStamp::observed(sources.request, &layout.request_sha256)?,
        run_report: FileStamp::observed(sources.run_report, &source.report_sha256)?,
        module_inventory: inventory,
    };
    Ok((receipt, verification))
}
