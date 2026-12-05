//! Reconstruct a typed modular decoder from its saved offline evidence.
use super::{Placement, inventory::PlacementSource, preview_with_slot_counts, profile::Provenance};
use crate::{
    input_group::read_json,
    model::{Field, Identity, Profile},
    review::check_cancel,
};
use anyhow::{Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{path::Path, sync::atomic::AtomicBool};

const MAX_PROFILE_BYTES: u64 = 16 * 1024 * 1024;

pub struct Sources<'a> {
    pub esi: &'a Path,
    pub device: Option<usize>,
    pub request: &'a Path,
    pub run_report: &'a Path,
    pub inventory: Option<&'a Path>,
}

#[derive(Debug, Serialize)]
pub struct Verification {
    schema: u32,
    scope: &'static str,
    profile_file_name: String,
    pub(super) profile_sha256: String,
    identity: Identity,
    slots: Vec<u32>,
    rebuilt: bool,
    pub verified: bool,
    issues: Vec<Issue>,
}

#[derive(Debug, Serialize)]
struct Issue {
    check: &'static str,
    detail: String,
}

impl Verification {
    pub(super) fn require_verified(&self) -> Result<()> {
        if let Some(issue) = self.issues.first() {
            anyhow::bail!("{}: {}", issue.check, issue.detail);
        }
        Ok(())
    }

    fn check(&mut self, equal: bool, check: &'static str, detail: impl Into<String>) {
        if !equal {
            self.issues.push(Issue {
                check,
                detail: detail.into(),
            });
        }
    }

    fn digest(&mut self, check: &'static str, recorded: &str, supplied: &str) {
        self.check(
            recorded.eq_ignore_ascii_case(supplied),
            check,
            format!("profile SHA-256 {recorded}, supplied SHA-256 {supplied}"),
        );
    }
}

pub fn verify(path: &Path, sources: Sources<'_>) -> Result<Verification> {
    Ok(inspect(path, &sources, None)?.1)
}

pub(super) fn inspect(
    path: &Path,
    sources: &Sources<'_>,
    stop: Option<&AtomicBool>,
) -> Result<(Profile, Verification)> {
    check_cancel(stop)?;
    let (saved, raw): (Profile, _) = read_json(path, MAX_PROFILE_BYTES)?;
    check_cancel(stop)?;
    saved
        .validate()
        .context("validate saved modular decoder profile")?;
    let provenance = saved
        .modular_decoder
        .as_ref()
        .context("profile has no modular decoder provenance")?;
    provenance
        .typed_layout
        .as_ref()
        .context("profile has no typed module layout")?;
    let identity = saved
        .expected_identity
        .as_ref()
        .context("profile has no expected identity")?;
    let mut result = Verification {
        schema: 1,
        scope: "saved_typed_modular_decoder_reconstruction",
        profile_file_name: path
            .file_name()
            .context("profile path has no file name")?
            .to_string_lossy()
            .into_owned(),
        profile_sha256: hex::encode(Sha256::digest(raw)),
        identity: identity.clone(),
        slots: provenance.slots.clone(),
        rebuilt: false,
        verified: false,
        issues: Vec::new(),
    };
    if provenance.module_inventory.is_some() != sources.inventory.is_some() {
        result.check(
            false,
            "inventory_source",
            if provenance.module_inventory.is_some() {
                "supply the module inventory recorded in the profile"
            } else {
                "the profile records manual placements without a module inventory"
            },
        );
        return Ok((saved, result));
    }
    let rebuilt = rebuild(identity, provenance, sources, stop);
    check_cancel(stop)?;
    match rebuilt {
        Ok(rebuilt) => {
            result.rebuilt = true;
            result.compare_profiles(&saved, provenance, rebuilt)?;
            result.verified = result.issues.is_empty();
        }
        Err(error) => result.check(false, "reconstruction", format!("{error:#}")),
    }
    Ok((saved, result))
}

fn rebuild(
    identity: &Identity,
    provenance: &Provenance,
    sources: &Sources<'_>,
    stop: Option<&AtomicBool>,
) -> Result<Profile> {
    check_cancel(stop)?;
    let placements: Vec<_> = if provenance
        .module_inventory
        .as_ref()
        .is_some_and(|inventory| inventory.placement_source == PlacementSource::SavedDetected)
    {
        Vec::new()
    } else {
        provenance
            .slots
            .iter()
            .enumerate()
            .map(|(slot, &module_ident)| Placement { slot, module_ident })
            .collect()
    };
    let mut preview = preview_with_slot_counts(
        sources.esi,
        sources.device,
        Some(identity),
        &placements,
        sources.inventory,
        &provenance.slot_counts,
    )?;
    check_cancel(stop)?;
    preview.compose_expected_layout(sources.request)?;
    check_cancel(stop)?;
    preview.compare_saved_run(sources.run_report)?;
    check_cancel(stop)?;
    preview.offline_profile()
}

impl Verification {
    fn compare_profiles(
        &mut self,
        saved: &Profile,
        old: &Provenance,
        mut rebuilt: Profile,
    ) -> Result<()> {
        let saved_esi = saved
            .esi
            .as_ref()
            .context("saved decoder has no ESI provenance")?;
        let rebuilt_esi = rebuilt
            .esi
            .as_mut()
            .context("rebuilt decoder has no ESI provenance")?;
        self.digest("esi_hash", &saved_esi.sha256, &rebuilt_esi.sha256);
        rebuilt_esi.file_name.clone_from(&saved_esi.file_name);
        rebuilt_esi.sha256.clone_from(&saved_esi.sha256);
        self.check(
            saved_esi == rebuilt_esi,
            "esi_provenance",
            "retained ESI metadata differs from the reconstruction",
        );

        let new = rebuilt
            .modular_decoder
            .as_mut()
            .context("rebuilt profile has no modular provenance")?;
        self.digest("run_report_hash", &old.report_sha256, &new.report_sha256);
        new.report_file_name.clone_from(&old.report_file_name);
        new.report_sha256.clone_from(&old.report_sha256);

        let old_layout = old
            .typed_layout
            .as_ref()
            .context("saved profile has no typed layout")?;
        let new_layout = new
            .typed_layout
            .as_mut()
            .context("rebuilt profile has no typed layout")?;
        self.digest(
            "layout_request_hash",
            &old_layout.request_sha256,
            &new_layout.request_sha256,
        );
        new_layout
            .request_file_name
            .clone_from(&old_layout.request_file_name);
        new_layout
            .request_sha256
            .clone_from(&old_layout.request_sha256);

        if let (Some(a), Some(b)) = (&old.module_inventory, &mut new.module_inventory) {
            self.digest("module_inventory_hash", &a.sha256, &b.sha256);
            b.file_name.clone_from(&a.file_name);
            b.sha256.clone_from(&a.sha256);
        }
        self.check(
            old == new && (saved.tx_bytes, saved.rx_bytes) == (rebuilt.tx_bytes, rebuilt.rx_bytes),
            "modular_provenance",
            "slot choices, typed layouts or directional evidence differ from the reconstruction",
        );
        self.check(
            same_fields(&saved.tx, &rebuilt.tx),
            "tx_decoder_fields",
            "Tx decoder fields differ from the reconstruction",
        );
        self.check(
            same_fields(&saved.rx, &rebuilt.rx),
            "rx_decoder_fields",
            "Rx decoder fields differ from the reconstruction",
        );
        Ok(())
    }
}

fn same_fields(saved: &[Field], rebuilt: &[Field]) -> bool {
    saved.len() == rebuilt.len()
        && saved.iter().zip(rebuilt).all(|(field, expected)| {
            let mut field = field.clone();
            field.log = expected.log;
            field == *expected
        })
}
