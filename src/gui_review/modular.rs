use super::BundleDecoder;
use eframe::egui;
use ethercat_workbench::{
    esi::modular_preview::{bundle::Review, inventory::PlacementSource},
    model::Source,
    review::Task,
};
use std::path::PathBuf;

const FIELDS_PER_PAGE: usize = 16;

#[derive(Default)]
pub(super) struct Panel {
    pub(super) path: String,
    rx: bool,
    page: usize,
}

impl Panel {
    pub(super) fn task(&self) -> Task {
        Task::ReviewModularBundle {
            directory: PathBuf::from(self.path.trim()),
        }
    }

    pub(super) fn controls(&mut self, ui: &mut egui::Ui, enabled: bool) -> Option<Task> {
        super::bundle_folder(
            ui,
            &mut self.path,
            enabled,
            ".local/module-decoder-bundle",
            "Verify modular decoder bundle",
        )
        .then(|| {
            self.page = 0;
            self.task()
        })
    }

    pub(super) fn show(
        &mut self,
        ui: &mut egui::Ui,
        result: &Review,
        enabled: bool,
    ) -> Option<BundleDecoder> {
        let profile = &result.profile;
        ui.separator();
        ui.strong("Verified modular decoder bundle");
        ui.label(result.verified.directory.display().to_string());
        if let Some(identity) = &profile.expected_identity {
            ui.label(format!("ESI identity · {identity}"));
        }
        ui.label(format!(
            "Saved images · TxPDO {} bytes · RxPDO {} bytes",
            profile.tx_bytes, profile.rx_bytes
        ));
        let previous_direction = self.rx;
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.rx, false, "TxPDO fields");
            ui.selectable_value(&mut self.rx, true, "RxPDO fields");
        });
        if self.rx != previous_direction {
            self.page = 0;
        }
        let fields = if self.rx { &profile.rx } else { &profile.tx };
        let decode = ui
            .add_enabled(
                enabled && !fields.is_empty(),
                egui::Button::new("Decode payload…"),
            )
            .clicked();
        if fields.is_empty() {
            ui.label("No mapped fields in this saved direction.");
        } else {
            let last_page = fields.len().div_ceil(FIELDS_PER_PAGE) - 1;
            self.page = self.page.min(last_page);
            if last_page > 0 {
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(self.page > 0, egui::Button::new("Previous"))
                        .clicked()
                    {
                        self.page -= 1;
                    }
                    ui.label(format!("Page {} of {}", self.page + 1, last_page + 1));
                    if ui
                        .add_enabled(self.page < last_page, egui::Button::new("Next"))
                        .clicked()
                    {
                        self.page += 1;
                    }
                });
            }
            egui::Grid::new("saved_modular_fields")
                .striped(true)
                .show(ui, |ui| {
                    for heading in ["Field", "Start bit", "Width (bits)", "Type", "Source"] {
                        ui.strong(heading);
                    }
                    ui.end_row();
                    for field in fields
                        .iter()
                        .skip(self.page * FIELDS_PER_PAGE)
                        .take(FIELDS_PER_PAGE)
                    {
                        ui.label(&field.name);
                        ui.monospace(field.bit.to_string());
                        ui.monospace(field.width.to_string());
                        ui.label(format!("{:?}", field.kind));
                        ui.label(match field.source {
                            Source::Manual => "Manual",
                            Source::Esi => "ESI",
                            Source::Override => "Override",
                        });
                        ui.end_row();
                    }
                });
        }
        if !profile.staged_rx_hex.is_empty() {
            ui.collapsing("Offline staged RxPDO bytes", |ui| {
                ui.label(egui::RichText::new(&profile.staged_rx_hex).monospace());
            });
        }
        ui.collapsing("Verified source evidence", |ui| {
            ui.label(format!(
                "Bundle receipt SHA-256 {}",
                result.verified.receipt_sha256
            ));
            if let Some(esi) = &profile.esi {
                ui.label(format!("ESI · {}", esi.file_name));
            }
            if let Some(decoder) = &profile.modular_decoder {
                ui.label(format!(
                    "Saved run · {} · {}",
                    decoder.report_file_name, decoder.reported_backend
                ));
                if let Some(layout) = &decoder.typed_layout {
                    ui.label(format!("Assignment request · {}", layout.request_file_name));
                }
                if let Some(inventory) = &decoder.module_inventory {
                    let label = match inventory.placement_source {
                        PlacementSource::Manual => "Manual slots with saved inventory",
                        PlacementSource::SavedDetected => "Slots from saved inventory",
                    };
                    ui.label(format!("{label} · {}", inventory.file_name));
                } else {
                    ui.label("Manually selected slots");
                }
            }
        });
        decode.then(|| BundleDecoder {
            directory: result.verified.directory.clone(),
            fields: fields.clone(),
            bytes: if self.rx {
                profile.rx_bytes
            } else {
                profile.tx_bytes
            },
            rx: self.rx,
            staged_hex: if self.rx {
                profile.staged_rx_hex.clone()
            } else {
                String::new()
            },
            hex: String::new(),
        })
    }
}
