# Research and handoff brief

The observed PDO workflow checks an expected device layout before export and records the request digest alongside the observed geometry. Version **0.127.0** adds verification by reconstructing the saved decoder from the export inputs. Physical qualification remains open. [Decoder verification](pdo-selection.md#verify-a-saved-observed-pdo-decoder) · [Verification history](../VERIFICATION.md)

## Decisions to retain

| Area | Current position | Detailed evidence |
| --- | --- | --- |
| Backend | EtherCrab 0.7.1, pinned to `fec2730823ce1eb62425f83d5df49d678f03b104`; Windows x64 Npcap transport and a dedicated cyclic worker | [Source/backend review](ethercrab-review.md) |
| Device scope | One SubDevice, identity/PDO/AL/WKC checks and input-only SAFEOP cycles; GUI and CSV work stay outside acquisition | [Operations](operations.md), [ownership](development.md) |
| Profiles | ESI identity/revision selection, retained catalogs, manual/overridden fields, offline mode/PDO and typed Rx staging; expectations remain separate from discovered evidence | [PDO choices](pdo-selection.md), [synchronization review](esi-sync-review.md), [typed staging](output-staging.md) |
| Timing/logging | A requested 1 ms period is a measurement target. Keep device/DC settings, host send/all-reply/valid-input spacing, capture clocks and independent losses separate. Every-valid logging includes unchanged data; on-change selection does not define valid-input timing | [Timing comparisons](benchmark-comparison.md), [CSV audits](capture-audit.md) |
| Desktop workflow | Device, Inputs, Outputs, Logging, Mappings, Integration, Diagnostics and saved Review; persistent stop/status, locked active settings and explicit SAFEOP review | [Desktop workflows](desktop-workspace.md) |
| Saved evidence | Audited scheduler comparisons, portable evidence export, verified reopening and bundle recomparison | [Desktop review](desktop-review.md#bundle-comparison-evidence) |
| Host readiness | `check-runtime` and the desktop prerequisites window read Npcap file/service/policy metadata; exclusive background GUI jobs and protected export; capture access stays unprobed | [Host checks](runtime-check.md) |

The portable package retains dependency notices and excludes Npcap runtime/driver files. Use the existing installation/licensing references in the [README](../README.md#install) and source review. EthernetIPWorkbench remains a read-only UX/pipeline reference, not an EtherCAT protocol specification.

## Known gap and next bench decision

EtherCrab's early private PDO initializer still expects expedited small-object CoE uploads. Workbench's later normal/segmented uploader does not replace that initializer. The authored failure fixtures preserve this phase boundary and verify INIT cleanup. If the selected device exposes the gap, compare a bounded initializer change or SOEM against its actual behavior and applicable licensing before choosing a backend change.

The physical device and revision, ESI, isolated NIC and signal to log are pending. With the selected device and approved setup scope, establish SAFEOP input by observing an independent signal change. Run repeated deadline and relative scheduler trials with the GUI and logger active. The implemented physical acquisition path covers one-device SAFEOP input. OP output and DC activation have dedicated virtual rehearsals. Live outputs, PDO downloads, DC activation and grouped acquisition still require implementation and approval for the intended hardware. [Bench guide](bench-qualification.md) · [Output rehearsal](output-staging.md#rehearse-op-time-and-watchdog-limits) · [Roadmap](../ROADMAP.md)

## Where to find retained evidence

- Delivery ZIPs are in the Codex workspace’s `outputs` directory. Matching receipts are under `.local/releases/`. The current Windows x64 executables are in `target/x86_64-pc-windows-msvc/release/`. Cargo recreates its host caches in `target/debug/` and `target/release/` after cleanup.
- `.local/research-archive/` contains older source and bench research, captured evidence and failure receipts. Use the dated index and archive manifests to recover selected files for review. Historical report paths identify the original evidence location.
- `.local/scratch-retention-20261209/` contains the verified archive and restoration map for historical package checks and fixture evidence collected from the retired scratch workspace. Recent release reports and unresolved failures are retained in `.local/` beside the archive directories.

Keep the locked build environment, vendor originals, current release evidence and unresolved failures available. Use the [verification history](../VERIFICATION.md) for published test outcomes and the [bench guide](bench-qualification.md) for physical acceptance.
