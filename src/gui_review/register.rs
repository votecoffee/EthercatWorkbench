use super::BundleDecoder;
use eframe::egui;
use ethercat_workbench::{esi::register_pdos::bundle::Review, model::payload_hex, review::Task};
use std::path::PathBuf;

#[derive(Default)]
pub(super) struct Panel {
    pub(super) path: String,
}

impl Panel {
    pub(super) fn task(&self) -> Task {
        Task::ReviewRegisterBundle {
            directory: PathBuf::from(self.path.trim()),
        }
    }

    pub(super) fn controls(&mut self, ui: &mut egui::Ui, enabled: bool) -> Option<Task> {
        let clicked = super::bundle_folder(
            ui,
            &mut self.path,
            enabled,
            ".local/register-decoder-bundle",
            "Verify register decoder bundle",
        );
        clicked.then(|| self.task())
    }
}

pub(super) fn show(ui: &mut egui::Ui, result: &Review, enabled: bool) -> Option<BundleDecoder> {
    ui.separator();
    ui.strong("Verified register decoder bundle");
    ui.label(result.verified.directory.display().to_string());
    let decoder = result.profile.register_decoder.as_ref()?;
    ui.label(format!(
        "Saved register data · station {:#06x} · {} bytes",
        decoder.station_address, result.profile.tx_bytes
    ));
    let open = ui
        .add_enabled(enabled, egui::Button::new("Decode saved register payload…"))
        .clicked();
    if let Ok(data) = payload_hex(&decoder.packed_hex) {
        egui::Grid::new("saved_register_fields")
            .striped(true)
            .show(ui, |ui| {
                ui.strong("Field");
                ui.strong("Value");
                ui.end_row();
                for field in &result.profile.tx {
                    ui.label(&field.name);
                    ui.monospace(field.decode(&data).unwrap_or_else(|| "Unavailable".into()));
                    ui.end_row();
                }
            });
    }
    ui.collapsing("Packed sample and evidence", |ui| {
        ui.monospace(&decoder.packed_hex);
        ui.label(format!(
            "Bundle receipt SHA-256 {}",
            result.verified.receipt_sha256
        ));
        ui.label(format!("Original reply · {}", decoder.reply_file_name));
        if let Some(identity) = &result.profile.expected_identity {
            ui.label(format!("ESI identity · {identity}"));
        }
        if let Some(index) = decoder.pdo_index {
            ui.label(format!("PDO {index:#06x} · {} bits", decoder.packed_bits));
        }
        for pdo in &decoder.pdos {
            ui.label(format!(
                "PDO {:#06x} · bit {} · {} bits",
                pdo.pdo_index, pdo.bit_offset, pdo.width_bits
            ));
        }
        if !decoder.withheld_bits.is_empty() {
            ui.label(format!(
                "Withheld field offsets · {:?}",
                decoder.withheld_bits
            ));
        }
    });
    open.then(|| {
        let mut handoff = BundleDecoder::new(&result.verified.directory, &result.profile, false);
        handoff.hex.clone_from(&decoder.packed_hex);
        handoff.saved_payload = Some(("Load saved register payload", decoder.packed_hex.clone()));
        handoff
    })
}
