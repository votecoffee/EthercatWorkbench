//! Reconstruct a saved observed PDO decoder from independently supplied export inputs.
use super::profile::{Choice, build_with_layout};
use crate::{
    input_group::read_json,
    model::{Field, Identity, Profile},
};
use anyhow::{Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::Path;

const MAX_PROFILE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Serialize)]
pub struct Verification {
    schema: u32,
    scope: &'static str,
    identity: Identity,
    profile_sha256: String,
    baseline_sha256: String,
    run_report_sha256: Option<String>,
    layout_request_sha256: Option<String>,
    pub verified: bool,
    issues: Vec<Issue>,
}

#[derive(Debug, Serialize)]
struct Issue {
    check: &'static str,
    detail: String,
}

pub fn verify(
    path: &Path,
    baseline_path: &Path,
    run_report: &Path,
    tx_choices: &[Choice],
    rx_choices: &[Choice],
    expected_layout: Option<&Path>,
) -> Result<Verification> {
    let (saved, raw): (Profile, _) = read_json(path, MAX_PROFILE_BYTES)?;
    saved
        .validate()
        .context("validate saved observed PDO decoder")?;
    let recorded = saved
        .observed_decoder
        .as_ref()
        .context("profile has no observed PDO decoder provenance")?;
    let (baseline, baseline_raw): (Profile, _) = read_json(baseline_path, MAX_PROFILE_BYTES)?;
    baseline
        .validate()
        .context("validate export baseline profile")?;
    let mut result = Verification {
        schema: 1,
        scope: "saved_observed_pdo_decoder_reconstruction",
        identity: recorded.identity.clone(),
        profile_sha256: hex::encode(Sha256::digest(raw)),
        baseline_sha256: hex::encode(Sha256::digest(baseline_raw)),
        run_report_sha256: None,
        layout_request_sha256: None,
        verified: false,
        issues: Vec::new(),
    };
    if recorded.layout_request.is_some() != expected_layout.is_some() {
        result.check(
            false,
            "layout_request",
            "supply --expect-layout exactly when the saved decoder records a request",
        );
        return Ok(result);
    }
    let rebuilt = build_with_layout(
        &baseline,
        run_report,
        tx_choices,
        rx_choices,
        expected_layout,
    );
    let mut rebuilt = match rebuilt {
        Ok(rebuilt) => rebuilt,
        Err(error) => {
            result.check(false, "reconstruction", format!("{error:#}"));
            return Ok(result);
        }
    };
    if let (Some(recorded), Some(new)) = (&saved.esi, &mut rebuilt.esi) {
        result.digest("esi_hash", &recorded.sha256, &new.sha256);
        new.file_name.clone_from(&recorded.file_name);
        new.sha256.clone_from(&recorded.sha256);
    }
    result.check(
        saved.esi == rebuilt.esi,
        "esi_provenance",
        "retained ESI metadata differs from the baseline",
    );

    let new = rebuilt
        .observed_decoder
        .as_mut()
        .context("rebuilt profile has no observed PDO provenance")?;
    result.run_report_sha256 = Some(new.report_sha256.clone());
    result.digest(
        "run_report_hash",
        &recorded.report_sha256,
        &new.report_sha256,
    );
    new.report_file_name.clone_from(&recorded.report_file_name);
    new.report_sha256.clone_from(&recorded.report_sha256);
    if let (Some(recorded), Some(new)) = (&recorded.layout_request, &mut new.layout_request) {
        result.layout_request_sha256 = Some(new.sha256.clone());
        result.digest("layout_request_hash", &recorded.sha256, &new.sha256);
        new.file_name.clone_from(&recorded.file_name);
        new.sha256.clone_from(&recorded.sha256);
    }
    result.check(
        recorded == new,
        "observed_provenance",
        "observed layout, source or withheld offsets differ from the reconstruction",
    );
    result.check(
        same_fields(&saved.tx, &rebuilt.tx),
        "tx_decoder_fields",
        "Tx decoder fields differ from the reconstruction",
    );
    result.check(
        same_fields(&saved.rx, &rebuilt.rx),
        "rx_decoder_fields",
        "Rx decoder fields differ from the reconstruction",
    );
    result.verified = result.issues.is_empty();
    Ok(result)
}

impl Verification {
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

fn same_fields(saved: &[Field], rebuilt: &[Field]) -> bool {
    saved.len() == rebuilt.len()
        && saved.iter().zip(rebuilt).all(|(field, expected)| {
            let mut field = field.clone();
            field.log = expected.log;
            field == *expected
        })
}
