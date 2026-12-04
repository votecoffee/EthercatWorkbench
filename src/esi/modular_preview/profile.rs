//! Build standard offline profiles from ESI labels and matched saved PDO positions.
use super::{
    SlotCount, SlotPreview, decode::field_positions, readback::Comparison, slot_positions,
};
use crate::{
    model::{EsiSource, Field, Kind, Profile, Source},
    pdo::MappingSource,
    pdo_catalog::Direction,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    pub report_file_name: String,
    pub report_sha256: String,
    pub reported_backend: String,
    pub slots: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slot_counts: Vec<SlotCount>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_inventory: Option<super::inventory::Comparison>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typed_layout: Option<TypedLayout>,
    pub tx: ImageSource,
    pub rx: ImageSource,
}

impl Provenance {
    pub(crate) fn validate_slot_counts(&self, esi: &EsiSource) -> Result<()> {
        if !self.slot_counts.is_empty() {
            let modular = esi
                .modular
                .as_ref()
                .context("saved slot counts require ESI slot declarations")?;
            let positions = slot_positions(modular, &self.slot_counts)?;
            ensure!(
                positions.len() == self.slots.len(),
                "saved slot counts expand to {} positions, but the decoder has {}",
                positions.len(),
                self.slots.len()
            );
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypedLayout {
    pub request_file_name: String,
    pub request_sha256: String,
    pub tx: Vec<TemplateField>,
    pub rx: Vec<TemplateField>,
}

impl TypedLayout {
    pub(crate) fn validate(
        &self,
        profile: &Profile,
        baseline: &EsiSource,
        source: &Provenance,
    ) -> Result<()> {
        ensure!(
            !self.request_file_name.is_empty()
                && self.request_sha256.len() == 64
                && self
                    .request_sha256
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit())
                && (!self.tx.is_empty() || !self.rx.is_empty()),
            "invalid typed modular layout provenance"
        );
        ensure!(
            profile.expected_identity.as_ref() == Some(&baseline.identity),
            "typed modular decoder requires the exact ESI identity"
        );
        for (direction, definitions, image, bytes, fields, range) in [
            (
                Direction::Tx,
                &self.tx,
                &source.tx,
                profile.tx_bytes,
                &profile.tx,
                0x1a00..=0x1bff,
            ),
            (
                Direction::Rx,
                &self.rx,
                &source.rx,
                profile.rx_bytes,
                &profile.rx,
                0x1600..=0x17ff,
            ),
        ] {
            ensure!(
                image.image_bytes == bytes,
                "typed modular decoder image length differs from saved layout"
            );
            if definitions.is_empty() {
                continue;
            }
            ensure!(
                image.mapping_source == Some(MappingSource::Coe)
                    && definitions.windows(2).all(|pair| pair[0].bit < pair[1].bit),
                "invalid saved CoE provenance for typed {direction:?} module fields"
            );
            for definition in definitions {
                let expected = definition.field(direction);
                ensure!(
                    definition.module_ident != 0
                        && source.slots.get(definition.slot) == Some(&definition.module_ident)
                        && range.contains(&definition.pdo_index)
                        && definition.object_index != 0
                        && fields.iter().any(|field| {
                            field.bit == expected.bit
                                && field.width == expected.width
                                && field.kind == expected.kind
                                && field.source == Source::Manual
                                && field.pdo_index == expected.pdo_index
                                && field.object_index == expected.object_index
                                && field.subindex == expected.subindex
                        }),
                    "field at bit {} differs from the saved typed {direction:?} module layout",
                    definition.bit
                );
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemplateField {
    pub slot: usize,
    pub module_ident: u32,
    pub pdo_index: u16,
    pub object_index: u16,
    pub subindex: u8,
    pub bit: usize,
    pub width: usize,
    pub kind: Kind,
}

impl TemplateField {
    pub(super) fn field(&self, direction: Direction) -> Field {
        Field {
            name: format!(
                "Slot {} Object [{:04X}/{:04X}:{:02X} @{}]",
                self.slot, self.pdo_index, self.object_index, self.subindex, self.bit
            ),
            bit: self.bit,
            width: self.width,
            kind: self.kind,
            log: direction == Direction::Tx,
            source: Source::Manual,
            pdo_index: Some(self.pdo_index),
            object_index: Some(self.object_index),
            subindex: Some(self.subindex),
            ..Field::default()
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageSource {
    pub image_bytes: usize,
    pub mapping_source: Option<MappingSource>,
    pub withheld_pdos: Vec<u16>,
    pub unavailable_fields: Vec<UnavailableField>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub device_pdos: Vec<DevicePdoMember>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub withheld_device_pdos: Vec<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module_pdo_groups: Option<PdoGroupAudit>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PdoGroupAudit {
    pub group_order: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub device_pdos: Vec<DevicePdoMember>,
    pub padding: Vec<PdoGroupPadding>,
    pub errors: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevicePdoMember {
    pub pdo_index: u16,
    pub sync_manager: u8,
    pub bit: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PdoGroupPadding {
    pub group: usize,
    pub pdo_index: u16,
    pub alignment_bytes: Option<u32>,
    pub assigned: bool,
    pub bit: Option<usize>,
    pub width_bits: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnavailableField {
    pub name: String,
    pub reason: String,
}

pub(super) fn build(
    mut esi: EsiSource,
    readback: &Comparison,
    slots: &[SlotPreview],
    slot_counts: Vec<SlotCount>,
    module_inventory: Option<super::inventory::Comparison>,
    typed_layout: Option<TypedLayout>,
) -> Result<Profile> {
    readback.require_group_agreement()?;
    let tx_manual = typed_layout
        .as_ref()
        .map_or(&[][..], |layout| layout.tx.as_slice());
    let rx_manual = typed_layout
        .as_ref()
        .map_or(&[][..], |layout| layout.rx.as_slice());
    let (tx_source, tx) = image(Direction::Tx, readback, slots, &esi, tx_manual)?;
    let (rx_source, rx) = image(Direction::Rx, readback, slots, &esi, rx_manual)?;
    ensure!(
        !tx.is_empty() || !rx.is_empty(),
        "saved PDO layouts have no decodable device or module fields"
    );
    esi.default_tx_bytes = None;
    esi.default_rx_bytes = None;
    esi.pdo_catalog.clear();
    esi.dc_modes.clear();
    esi.notes.clear();

    let profile = Profile {
        name: format!("{} · Modular offline decoder", esi.device),
        expected_identity: Some(esi.identity.clone()),
        esi: Some(esi),
        tx_bytes: tx_source.image_bytes,
        rx_bytes: rx_source.image_bytes,
        tx,
        rx,
        modular_decoder: Some(Provenance {
            report_file_name: readback.file_name.clone(),
            report_sha256: readback.sha256.clone(),
            reported_backend: readback.reported_backend.clone(),
            slots: slots.iter().map(|slot| slot.module_ident).collect(),
            slot_counts,
            module_inventory,
            typed_layout,
            tx: tx_source,
            rx: rx_source,
        }),
        ..Profile::default()
    };
    profile.validate()?;
    Ok(profile)
}

fn image(
    direction: Direction,
    readback: &Comparison,
    slots: &[SlotPreview],
    esi: &EsiSource,
    manual: &[TemplateField],
) -> Result<(ImageSource, Vec<Field>)> {
    let image_bytes = readback.image_bytes(direction)?;
    let (positions, mut withheld_pdos) = field_positions(direction, slots, esi, readback);
    let mut fields = Vec::new();
    let mut unavailable_fields = Vec::new();
    for position in positions {
        let field = position.definition(direction);
        match field.validate() {
            Ok(()) => fields.push(field),
            Err(error) => unavailable_fields.push(UnavailableField {
                name: field.name,
                reason: error.to_string(),
            }),
        }
    }
    if !manual.is_empty() {
        withheld_pdos.retain(|pdo| !manual.iter().any(|definition| definition.pdo_index == *pdo));
        fields.extend(manual.iter().map(|definition| definition.field(direction)));
        fields.sort_by_key(|field| field.bit);
    }
    Ok((
        ImageSource {
            image_bytes,
            mapping_source: readback.mapping_source(direction),
            withheld_pdos,
            unavailable_fields,
            device_pdos: readback
                .device_pdos(direction)
                .iter()
                .filter_map(|pdo| {
                    let (bit, sync_manager) = pdo.matched_location()?;
                    Some(DevicePdoMember {
                        pdo_index: pdo.pdo_index,
                        sync_manager,
                        bit,
                    })
                })
                .collect(),
            withheld_device_pdos: readback.withheld_device_pdos(direction),
            module_pdo_groups: readback.module_pdo_groups(direction).cloned(),
        },
        fields,
    ))
}
