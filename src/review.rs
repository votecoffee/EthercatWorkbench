//! Background saved-file review, shared with the desktop without owning any bus state.
use crate::{
    benchmark, capture_audit, comparison_bundle,
    esi::{modular_preview::bundle as modular_bundle, register_pdos::bundle as register_bundle},
    input_group::bundle as group_bundle,
    model::Profile,
    pcap_inspect,
    shared_memory::reader,
};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::{
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    thread::{self, JoinHandle},
};

pub(crate) fn check_cancel(stop: Option<&AtomicBool>) -> Result<()> {
    ensure!(
        !stop.is_some_and(|stop| stop.load(Relaxed)),
        "saved-file review cancelled"
    );
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Input {
    pub report: PathBuf,
    pub csv: Option<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SharedDecoding {
    Raw,
    Profile(Box<Profile>),
    RunReport(PathBuf),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Task {
    InspectShared {
        file: PathBuf,
        decoding: SharedDecoding,
    },
    Audit(Input),
    Compare {
        inputs: Vec<Input>,
        audit_csv: bool,
    },
    InspectComparison {
        file: PathBuf,
    },
    CheckComparisonFiles {
        file: PathBuf,
        base: Option<PathBuf>,
        expected_sha256: String,
    },
    BundleComparison {
        file: PathBuf,
        base: Option<PathBuf>,
        output: PathBuf,
        expected_sha256: String,
    },
    VerifyBundle {
        directory: PathBuf,
    },
    ReviewGroupBundle {
        directory: PathBuf,
    },
    ReviewRegisterBundle {
        directory: PathBuf,
    },
    ReviewModularBundle {
        directory: PathBuf,
    },
    CompareBundle {
        directory: PathBuf,
        expected_receipt_sha256: String,
    },
    InspectPcap {
        file: PathBuf,
        profile: Box<Profile>,
        station: u16,
        preview_limit: usize,
        interface: Option<u32>,
    },
}

impl Task {
    pub fn validate(&self) -> Result<()> {
        let (inputs, csv) = match self {
            Self::VerifyBundle { directory }
            | Self::CompareBundle { directory, .. }
            | Self::ReviewGroupBundle { directory }
            | Self::ReviewRegisterBundle { directory }
            | Self::ReviewModularBundle { directory } => {
                ensure!(
                    !directory.as_os_str().is_empty(),
                    "enter an evidence bundle folder"
                );
                return Ok(());
            }
            Self::InspectShared { file, decoding } => {
                ensure!(
                    !file.as_os_str().is_empty(),
                    "enter a saved shared-input snapshot path"
                );
                match decoding {
                    SharedDecoding::Raw => {}
                    SharedDecoding::Profile(profile) => reader::check_profile(profile)?,
                    SharedDecoding::RunReport(path) => ensure!(
                        !path.as_os_str().is_empty(),
                        "enter the saved run report used for mapping"
                    ),
                }
                return Ok(());
            }
            Self::InspectPcap {
                file,
                profile,
                station,
                preview_limit,
                interface,
            } => {
                ensure!(!file.as_os_str().is_empty(), "enter a PCAP file path");
                ensure!(
                    interface.is_none_or(|id| id < 32),
                    "PCAPNG interface ID must be 0..31"
                );
                return pcap_inspect::validate_settings(profile, *station, *preview_limit);
            }
            Self::Audit(input) => (std::slice::from_ref(input), true),
            Self::InspectComparison { file }
            | Self::CheckComparisonFiles { file, .. }
            | Self::BundleComparison { file, .. } => {
                ensure!(
                    !file.as_os_str().is_empty(),
                    "enter a saved comparison JSON path"
                );
                if let Self::BundleComparison { output, .. } = self {
                    ensure!(!output.as_os_str().is_empty(), "enter a new bundle folder");
                }
                return Ok(());
            }
            Self::Compare { inputs, audit_csv } => {
                ensure!(
                    (2..=32).contains(&inputs.len()),
                    "select 2–32 reports for comparison"
                );
                (inputs.as_slice(), *audit_csv)
            }
        };
        for (index, input) in inputs.iter().enumerate() {
            ensure!(
                !input.report.as_os_str().is_empty(),
                "enter a saved report path for row {}",
                index + 1
            );
            if csv {
                ensure!(
                    input
                        .csv
                        .as_ref()
                        .is_some_and(|path| !path.as_os_str().is_empty()),
                    "enter a CSV base for every audited report (missing at row {})",
                    index + 1
                );
            }
        }
        Ok(())
    }

    pub fn execute(&self, stop: &AtomicBool) -> Result<Outcome> {
        self.validate()?;
        check_cancel(Some(stop))?;
        let outcome = match self {
            Self::InspectShared { file, decoding } => {
                let from_report = if let SharedDecoding::RunReport(path) = decoding {
                    reader::load_decoding_profile(None, Some(path))?
                } else {
                    None
                };
                check_cancel(Some(stop))?;
                let profile = match decoding {
                    SharedDecoding::Profile(profile) => Some(profile.as_ref()),
                    SharedDecoding::RunReport(_) => from_report.as_ref(),
                    SharedDecoding::Raw => None,
                };
                Outcome::Shared(Box::new(
                    reader::inspect_file_cancelable(file, profile, stop)?.inspection,
                ))
            }
            Self::InspectPcap {
                file,
                profile,
                station,
                preview_limit,
                interface,
            } => Outcome::Pcap(Box::new(pcap_inspect::inspect_cancelable(
                file,
                profile,
                *station,
                *preview_limit,
                *interface,
                stop,
            )?)),
            Self::Audit(input) => Outcome::Audit(Box::new(capture_audit::verify_cancelable(
                &input.report,
                input.csv.as_deref().context("CSV base missing")?,
                stop,
            )?)),
            Self::Compare { inputs, audit_csv } => {
                let reports: Vec<_> = inputs.iter().map(|input| input.report.clone()).collect();
                let bases: Vec<_> = inputs
                    .iter()
                    .filter_map(|input| input.csv.clone())
                    .collect();
                Outcome::Comparison(Box::new(benchmark::compare_cancelable(
                    &reports,
                    audit_csv.then_some(bases.as_slice()),
                    stop,
                )?))
            }
            Self::InspectComparison { file } => {
                Outcome::SavedComparison(Box::new(benchmark::inspect_saved_comparison(file, stop)?))
            }
            Self::CheckComparisonFiles {
                file,
                base,
                expected_sha256,
            } => Outcome::ComparisonFiles(Box::new(crate::comparison_files::check(
                file,
                base.as_deref(),
                Some(expected_sha256),
                stop,
            )?)),
            Self::BundleComparison {
                file,
                base,
                output,
                expected_sha256,
            } => {
                let directory = std::path::absolute(output).context("resolve bundle directory")?;
                let receipt = comparison_bundle::create_checked(
                    file,
                    base.as_deref(),
                    &directory,
                    Some(expected_sha256),
                    stop,
                )?;
                // The receipt is committed at this point, including if cancellation arrives late.
                return Ok(Outcome::ComparisonBundle(Box::new(CompletedBundle {
                    directory,
                    receipt,
                })));
            }
            Self::VerifyBundle { directory } => {
                Outcome::VerifiedBundle(Box::new(comparison_bundle::verify(directory, stop)?))
            }
            Self::ReviewGroupBundle { directory } => {
                Outcome::GroupBundle(Box::new(group_bundle::review(directory, Some(stop))?))
            }
            Self::ReviewRegisterBundle { directory } => {
                Outcome::RegisterBundle(Box::new(register_bundle::review(directory, Some(stop))?))
            }
            Self::ReviewModularBundle { directory } => {
                Outcome::ModularBundle(Box::new(modular_bundle::review(directory, Some(stop))?))
            }
            Self::CompareBundle {
                directory,
                expected_receipt_sha256,
            } => Outcome::BundleComparisonResult(Box::new(comparison_bundle::compare(
                directory,
                Some(expected_receipt_sha256),
                stop,
            )?)),
        };
        check_cancel(Some(stop))?;
        Ok(outcome)
    }
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum Outcome {
    Shared(Box<reader::Inspection>),
    Audit(Box<capture_audit::Audit>),
    Comparison(Box<benchmark::Comparison>),
    SavedComparison(Box<benchmark::SavedComparison>),
    ComparisonFiles(Box<crate::comparison_files::CheckedComparison>),
    ComparisonBundle(Box<CompletedBundle>),
    VerifiedBundle(Box<comparison_bundle::VerifiedBundle>),
    GroupBundle(Box<group_bundle::Review>),
    RegisterBundle(Box<register_bundle::Review>),
    ModularBundle(Box<modular_bundle::Review>),
    BundleComparisonResult(Box<benchmark::Comparison>),
    Pcap(Box<pcap_inspect::Report>),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum State {
    #[default]
    Idle,
    Running,
    Cancelling,
    Complete,
    Cancelled,
    Failed,
}
impl State {
    pub fn label(self) -> &'static str {
        match self {
            Self::Idle => "Ready",
            Self::Running => "Reviewing saved files",
            Self::Cancelling => "Cancelling saved-file review",
            Self::Complete => "Saved-file review complete",
            Self::Cancelled => "Saved-file review cancelled",
            Self::Failed => "Saved-file review failed",
        }
    }
}

pub struct Completed {
    pub task: Task,
    pub outcome: Outcome,
}
#[derive(Debug, Serialize)]
pub struct CompletedBundle {
    pub directory: PathBuf,
    pub receipt: comparison_bundle::Receipt,
}
struct Job {
    task: Task,
    stop: Arc<AtomicBool>,
    worker: JoinHandle<Result<Outcome>>,
}

#[derive(Default)]
pub struct Controller {
    job: Option<Job>,
    completed: Option<Completed>,
    bundle: Option<Box<CompletedBundle>>,
    error: Option<String>,
    state: State,
}

impl Controller {
    pub fn is_running(&self) -> bool {
        self.job.is_some()
    }
    pub fn is_bundling(&self) -> bool {
        self.job
            .as_ref()
            .is_some_and(|job| matches!(&job.task, Task::BundleComparison { .. }))
    }
    pub fn state(&self) -> State {
        self.state
    }
    pub fn completed(&self) -> Option<&Completed> {
        self.completed.as_ref()
    }
    pub fn bundle(&self) -> Option<&CompletedBundle> {
        self.bundle.as_deref()
    }
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    pub fn start(&mut self, task: Task) -> Result<()> {
        let execute = task.clone();
        self.launch(task, move |stop| execute.execute(stop))
    }

    fn launch(
        &mut self,
        task: Task,
        operation: impl FnOnce(&AtomicBool) -> Result<Outcome> + Send + 'static,
    ) -> Result<()> {
        ensure!(!self.is_running(), "a saved-file review is already running");
        task.validate()?;
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let worker = thread::Builder::new()
            .name("saved-file-review".into())
            .spawn(move || operation(&flag))
            .context("start saved-file review worker")?;
        if !matches!(
            &task,
            Task::BundleComparison { .. } | Task::CompareBundle { .. }
        ) {
            self.completed = None;
        }
        self.bundle = None;
        self.job = Some(Job { task, stop, worker });
        self.error = None;
        self.state = State::Running;
        Ok(())
    }

    pub fn cancel(&mut self) {
        if let Some(job) = &self.job {
            job.stop.store(true, Relaxed);
            self.state = State::Cancelling;
        }
    }

    pub fn poll(&mut self) {
        if !self
            .job
            .as_ref()
            .is_some_and(|job| job.worker.is_finished())
        {
            return;
        }
        let job = self.job.take().expect("finished job");
        match job.worker.join() {
            Ok(Ok(Outcome::ComparisonBundle(bundle))) => {
                self.bundle = Some(bundle);
                self.state = State::Complete;
            }
            _ if job.stop.load(Relaxed) => self.state = State::Cancelled,
            Ok(Ok(outcome)) => {
                self.completed = Some(Completed {
                    task: job.task,
                    outcome,
                });
                self.state = State::Complete;
            }
            Ok(Err(error)) => {
                self.error = Some(format!("{error:#}"));
                self.state = State::Failed;
            }
            Err(_) => {
                self.error = Some("saved-file review worker panicked".into());
                self.state = State::Failed;
            }
        }
    }

    pub fn save_new(&self, path: &Path) -> Result<()> {
        ensure!(
            !self.is_running(),
            "wait for saved-file review to finish before exporting"
        );
        let completed = self
            .completed
            .as_ref()
            .context("no completed review to export")?;
        ensure!(
            !matches!(completed.outcome, Outcome::SavedComparison(_)),
            "the saved comparison already has a JSON file"
        );
        ensure!(
            path.extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("json")),
            "export path must end in .json"
        );
        let mut file = std::fs::File::create_new(path)
            .context("create new review export; existing files are preserved")?;
        serde_json::to_writer_pretty(&mut file, &completed.outcome)?;
        writeln!(file)?;
        file.sync_all().context("flush review export")?;
        Ok(())
    }
}

impl Drop for Controller {
    fn drop(&mut self) {
        // The normal close path waits for evidence export to finish or cancel.
        if let Some(job) = &self.job {
            job.stop.store(true, Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        benchmark::{Frontend, RunContext},
        model::{Field, Profile},
        run::{Mode, RunOptions},
    };
    use std::{
        sync::{atomic::AtomicU64, mpsc},
        time::{Duration, Instant},
    };

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let parent = std::env::current_dir().unwrap().join(".local");
            std::fs::create_dir_all(&parent).unwrap();
            let root = parent.join(format!(
                "review-test-{}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Relaxed),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir(&root).unwrap();
            assert!(
                root.canonicalize()
                    .unwrap()
                    .starts_with(parent.canonicalize().unwrap())
            );
            let profile = Profile {
                tx_bytes: 1,
                tx: vec![Field {
                    name: "Counter".into(),
                    width: 8,
                    ..Field::default()
                }],
                ..Profile::default()
            };
            let options = RunOptions {
                frontend: Frontend::Cli,
                mode: Mode::Simulate { faults: false },
                duration: Duration::from_secs(1),
                csv: Some(root.join("capture.csv")),
                generation: 1,
            };
            let context = RunContext::new(&profile, &options).unwrap();
            let saved = serde_json::json!({"context":context,"scheduler":"deadline","requested_cycle_us":1000,
                "input_loss_timeout_ms":1000,"connection_generation":1,"cycles":1,"replies":1,"valid":0,
                "timeouts":0,"transport_errors":0,"missed_deadlines":0,"wkc_mismatches":1,"state_mismatches":0,
                "capture":{"selected":0,"written":0,"overruns":0,"utc_start":"2026-01-01T00:00:00Z","parts":1},
                "cancelled":false,"error":"Authored zero-valid review fixture"});
            std::fs::write(
                root.join("run.json"),
                serde_json::to_vec_pretty(&saved).unwrap(),
            )
            .unwrap();
            std::fs::write(root.join("capture.csv"),b"capture_start_utc,elapsed_us,sample_index,connection_generation,cycle_index,Counter\n").unwrap();
            Self(root)
        }
        fn task(&self) -> Task {
            Task::Audit(Input {
                report: self.0.join("run.json"),
                csv: Some(self.0.join("capture.csv")),
            })
        }

        fn pcap_task(&self) -> Task {
            let fixture: serde_json::Value =
                serde_json::from_str(include_str!("../samples/synthetic-replay.json")).unwrap();
            let exchanges = fixture["exchanges"].as_array().unwrap();
            let records = [
                exchanges[0]["request_hex"].as_str().unwrap(),
                exchanges[0]["received_hex"][0].as_str().unwrap(),
                exchanges[2]["received_hex"][0].as_str().unwrap(),
                exchanges[3]["received_hex"][0].as_str().unwrap(),
            ];
            let mut bytes = vec![
                0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0,
                0, 0,
            ];
            for (index, raw) in records.iter().enumerate() {
                let packet = hex::decode(raw).unwrap();
                for number in [
                    1_700_000_000,
                    index as u32 * 1000,
                    packet.len() as u32,
                    packet.len() as u32,
                ] {
                    bytes.extend(number.to_le_bytes());
                }
                bytes.extend(packet);
            }
            let file = self.0.join("capture.pcap");
            std::fs::write(&file, bytes).unwrap();
            Task::InspectPcap {
                file,
                profile: Box::new(
                    serde_json::from_str(include_str!("../samples/synthetic.json")).unwrap(),
                ),
                station: 0x1000,
                preview_limit: 16,
                interface: None,
            }
        }

        fn shared_task(&self) -> Task {
            use sha2::{Digest, Sha256};
            let saved: serde_json::Value =
                serde_json::from_slice(&std::fs::read(self.0.join("run.json")).unwrap()).unwrap();
            let profile: Profile =
                serde_json::from_value(saved["context"]["profile"].clone()).unwrap();
            // Independent authored schema-1 bytes; no producer, mapping or NIC is opened.
            let mut bytes = [0u8; crate::shared_memory::SIZE];
            bytes[..8].copy_from_slice(b"ECWBIN01");
            for (o, v) in [
                (8, 1u32),
                (12, 2560),
                (16, 512),
                (20, 1024),
                (264, 123),
                (268, 0x37f),
                (284, 1),
                (288, 1),
                (292, 1),
                (320, 1000),
                (324, 100),
                (328, 10),
            ] {
                bytes[o..o + 4].copy_from_slice(&v.to_le_bytes());
            }
            for (o, v) in [
                (24, 1u64),
                (32, 1700000000000000),
                (40, 1),
                (48, 200),
                (56, 1),
                (64, 1),
                (72, 1),
                (80, 100),
                (88, 1),
                (96, 1),
                (104, 100),
                (248, 1000),
                (256, 1000000),
                (336, 456),
            ] {
                bytes[o..o + 8].copy_from_slice(&v.to_le_bytes());
            }
            for (o, v) in [(272, 1u16), (274, 1), (276, 4)] {
                bytes[o..o + 2].copy_from_slice(&v.to_le_bytes());
            }
            bytes[344..358].copy_from_slice(b"review-fixture");
            bytes[440..447].copy_from_slice(b"Fixture");
            bytes[512] = 42;
            bytes[1536] = 42;
            bytes[408..440].copy_from_slice(&Sha256::digest(serde_json::to_vec(&profile).unwrap()));
            let file = self.0.join("shared.bin");
            std::fs::write(&file, bytes).unwrap();
            Task::InspectShared {
                file,
                decoding: SharedDecoding::Profile(Box::new(profile)),
            }
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            for name in [
                "run.json",
                "capture.csv",
                "result.json",
                "trial-0.json",
                "trial-1.json",
                "trial-0.csv",
                "trial-1.csv",
                "capture.pcap",
                "pcap-result.json",
                "shared.bin",
                "shared-result.json",
            ] {
                let _ = std::fs::remove_file(self.0.join(name));
            }
            let _ = std::fs::remove_dir(&self.0); // Nonrecursive; unknown files are preserved.
        }
    }
    fn finish(controller: &mut Controller) {
        let end = Instant::now() + Duration::from_secs(5);
        while controller.is_running() && Instant::now() < end {
            controller.poll();
            thread::sleep(Duration::from_millis(1));
        }
        assert!(
            !controller.is_running(),
            "review worker exceeded test bound"
        );
    }

    #[test]
    fn validates_paths_counts_and_pre_cancelled_work_without_opening_files() {
        let input = Input {
            report: "missing.json".into(),
            csv: None,
        };
        assert!(Task::Audit(input.clone()).validate().is_err());
        assert!(
            Task::Compare {
                inputs: vec![input.clone()],
                audit_csv: false
            }
            .validate()
            .is_err()
        );
        assert!(
            Task::Compare {
                inputs: vec![input.clone(); 33],
                audit_csv: false
            }
            .validate()
            .is_err()
        );
        assert!(
            Task::Compare {
                inputs: vec![input.clone(); 2],
                audit_csv: false
            }
            .validate()
            .is_ok()
        );
        let task = Task::Audit(Input {
            csv: Some("missing.csv".into()),
            ..input
        });
        assert!(
            task.execute(&AtomicBool::new(true))
                .unwrap_err()
                .to_string()
                .contains("cancelled")
        );
    }

    #[test]
    fn pcap_job_freezes_the_profile_and_exports_the_same_schema_as_the_cli() {
        let fixture = Fixture::new();
        let mut edited = fixture.pcap_task();
        let original = edited.clone();
        let mut controller = Controller::default();
        controller.start(edited.clone()).unwrap();
        if let Task::InspectPcap {
            file,
            profile,
            station,
            preview_limit,
            interface,
        } = &mut edited
        {
            *file = "different.pcap".into();
            profile.name = "Later edits".into();
            profile.tx[0].name = "Different field".into();
            *station = 42;
            *preview_limit = 0;
            *interface = Some(1);
        }
        finish(&mut controller);
        assert_eq!(controller.state(), State::Complete);
        let completed = controller.completed().unwrap();
        assert_eq!(completed.task, original);
        assert_ne!(completed.task, edited);
        let Outcome::Pcap(report) = &completed.outcome else {
            panic!("expected PCAP")
        };
        assert_eq!(report.counts.requests, 1);
        assert_eq!(report.counts.replies, 3);
        assert_eq!(report.counts.valid_safeop_replies, 1);
        assert_eq!(report.counts.wkc_mismatches, 1);
        assert_eq!(report.counts.al_mismatches, 1);
        assert_eq!(report.preview[0].values[0].value.as_deref(), Some("4"));
        assert_eq!(report.preview[0].values[0].field, "Counter");
        assert_eq!(report.profile.name, "Synthetic fixture");
        let Task::InspectPcap {
            file,
            profile,
            station,
            preview_limit,
            interface,
        } = &original
        else {
            unreachable!()
        };
        let cli =
            pcap_inspect::inspect_interface(file, profile, *station, *preview_limit, *interface)
                .unwrap();
        assert_eq!(
            serde_json::to_value(&completed.outcome).unwrap(),
            serde_json::to_value(cli).unwrap()
        );
        let source = std::fs::read(file).unwrap();
        let output = fixture.0.join("pcap-result.json");
        controller.save_new(&output).unwrap();
        let saved = std::fs::read(&output).unwrap();
        assert!(saved.ends_with(b"\n") && !saved.starts_with(&[0xef, 0xbb, 0xbf]));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&saved).unwrap(),
            serde_json::to_value(&completed.outcome).unwrap()
        );
        assert!(controller.save_new(&output).is_err());
        assert_eq!(std::fs::read(output).unwrap(), saved);
        assert_eq!(std::fs::read(file).unwrap(), source);
    }

    #[test]
    fn validates_pcap_jobs_before_replacing_a_completed_result() {
        let fixture = Fixture::new();
        let original = fixture.pcap_task();
        let mut controller = Controller::default();
        controller.start(original.clone()).unwrap();
        finish(&mut controller);
        for invalid in 0..5 {
            let mut task = original.clone();
            if let Task::InspectPcap {
                file,
                profile,
                station,
                preview_limit,
                interface,
            } = &mut task
            {
                match invalid {
                    0 => *file = PathBuf::new(),
                    1 => profile.tx_bytes = 0,
                    2 => *station = 0xffff,
                    3 => *preview_limit = 65,
                    _ => *interface = Some(32),
                }
            }
            assert!(controller.start(task).is_err());
            assert_eq!(controller.state(), State::Complete);
            assert_eq!(controller.completed().unwrap().task, original);
        }
    }

    #[test]
    fn selected_pcapng_worker_freezes_interface_and_exports_only_selected_frame_analysis() {
        fn block(kind: u32, mut body: Vec<u8>) -> Vec<u8> {
            while !body.len().is_multiple_of(4) {
                body.push(0);
            }
            let len = body.len() as u32 + 12;
            [
                kind.to_le_bytes().to_vec(),
                len.to_le_bytes().to_vec(),
                body,
                len.to_le_bytes().to_vec(),
            ]
            .concat()
        }
        let fixture = Fixture::new();
        let mut task = fixture.pcap_task();
        let Task::InspectPcap {
            file, interface, ..
        } = &mut task
        else {
            unreachable!()
        };
        let raw = std::fs::read(&*file).unwrap();
        let mut section = 0x1a2b3c4du32.to_le_bytes().to_vec();
        section.extend([1, 0, 0, 0]);
        section.extend((-1i64).to_le_bytes());
        let idb = block(1, vec![1, 0, 0, 0, 255, 255, 0, 0]);
        let mut bytes = [block(0x0a0d0d0a, section), idb.clone(), idb].concat();
        let mut statistics = Vec::new();
        for word in [1u32, 0, 20000] {
            statistics.extend(word.to_le_bytes());
        }
        statistics.extend(5u16.to_le_bytes());
        statistics.extend(8u16.to_le_bytes());
        statistics.extend(7u64.to_le_bytes());
        bytes.extend(block(5, statistics));
        // Independent block writer using the already-authored Ethernet frames. The first
        // frame is excluded, so exported preview indexes must still refer to the whole file.
        let mut offset = 24;
        let mut index = 0;
        while offset < raw.len() {
            let captured =
                u32::from_le_bytes(raw[offset + 8..offset + 12].try_into().unwrap()) as usize;
            let packet = &raw[offset + 16..offset + 16 + captured];
            let make = |id: u32| {
                let mut body = Vec::new();
                for value in [id, 0, index * 1000, captured as u32, captured as u32] {
                    body.extend(value.to_le_bytes());
                }
                body.extend(packet);
                block(6, body)
            };
            if index == 0 {
                bytes.extend(make(0));
            }
            bytes.extend(make(1));
            offset += 16 + captured;
            index += 1;
        }
        std::fs::write(&*file, &bytes).unwrap();
        *interface = Some(1);
        let original = task.clone();
        let mut controller = Controller::default();
        controller.start(task.clone()).unwrap();
        if let Task::InspectPcap { interface, .. } = &mut task {
            *interface = Some(0);
        }
        finish(&mut controller);
        assert_eq!(
            controller.state(),
            State::Complete,
            "{:?}",
            controller.error()
        );
        assert_eq!(controller.completed().unwrap().task, original);
        let Outcome::Pcap(report) = &controller.completed().unwrap().outcome else {
            unreachable!()
        };
        assert_eq!(report.counts.packets, 4);
        assert_eq!(report.preview[0].packet_index, 3);
        let m = report.pcapng.as_ref().unwrap();
        assert_eq!(report.counts.timestamp_regressions, 0);
        assert_eq!(m.statistics.len(), 1);
        assert_eq!(
            (
                m.statistics[0].block_index,
                m.statistics[0].interface_id,
                m.statistics[0].interface_dropped
            ),
            (4, 1, Some(7))
        );
        assert_eq!(
            (m.interface_id, m.total_packets, m.skipped_packets),
            (1, 5, 1)
        );
        let Task::InspectPcap {
            file,
            profile,
            station,
            preview_limit,
            interface,
        } = &original
        else {
            unreachable!()
        };
        let expected =
            pcap_inspect::inspect_interface(file, profile, *station, *preview_limit, *interface)
                .unwrap();
        let out = fixture.0.join("pcap-result.json");
        controller.save_new(&out).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&std::fs::read(out).unwrap()).unwrap(),
            serde_json::to_value(expected).unwrap()
        );
        assert_eq!(std::fs::read(file).unwrap(), bytes);
    }

    #[test]
    fn a_cancelled_pcap_job_publishes_no_partial_or_late_result() {
        let fixture = Fixture::new();
        let task = fixture.pcap_task();
        let stop = AtomicBool::new(true);
        assert!(
            task.execute(&stop)
                .unwrap_err()
                .to_string()
                .contains("cancelled")
        );
        let mut controller = Controller::default();
        controller.start(task).unwrap();
        controller.cancel();
        finish(&mut controller);
        assert_eq!(controller.state(), State::Cancelled);
        assert!(controller.completed().is_none() && controller.error().is_none());
        let output = fixture.0.join("pcap-result.json");
        assert!(controller.save_new(&output).is_err() && !output.exists());
    }

    #[test]
    fn real_audit_preserves_outcome_and_exports_the_cli_schema_without_overwriting_inputs() {
        let fixture = Fixture::new();
        let mut controller = Controller::default();
        assert_eq!(controller.state(), State::Idle);
        controller.start(fixture.task()).unwrap();
        finish(&mut controller);
        assert_eq!(controller.state(), State::Complete);
        let Outcome::Audit(audit) = &controller.completed().unwrap().outcome else {
            panic!("expected audit")
        };
        assert_eq!(audit.rows, 0);
        assert!(audit.run_error.is_some());
        let original = std::fs::read(fixture.0.join("run.json")).unwrap();
        assert!(controller.save_new(&fixture.0.join("run.json")).is_err());
        assert_eq!(std::fs::read(fixture.0.join("run.json")).unwrap(), original);
        controller.save_new(&fixture.0.join("result.json")).unwrap();
        let exported = std::fs::read(fixture.0.join("result.json")).unwrap();
        assert!(!exported.starts_with(b"\xef\xbb\xbf") && exported.ends_with(b"\n"));
        let value: serde_json::Value = serde_json::from_slice(&exported).unwrap();
        assert_eq!(value["rows"], 0);
        assert_eq!(value["report_sha256"], audit.report_sha256);
        assert!(value.get("Audit").is_none());
        assert!(controller.save_new(&fixture.0.join("wrong.txt")).is_err());
        assert!(!fixture.0.join("wrong.txt").exists());
    }

    #[test]
    fn rejects_overlapping_jobs_and_exports_then_cancels_without_a_result() {
        let fixture = Fixture::new();
        let task = fixture.task();
        let execute = task.clone();
        let (release, wait) = mpsc::channel();
        let mut controller = Controller::default();
        controller
            .launch(task, move |stop| {
                wait.recv_timeout(Duration::from_secs(5))?;
                execute.execute(stop)
            })
            .unwrap();
        assert!(controller.start(fixture.task()).is_err());
        assert!(controller.save_new(&fixture.0.join("result.json")).is_err());
        controller.cancel();
        assert_eq!(controller.state(), State::Cancelling);
        release.send(()).unwrap();
        finish(&mut controller);
        assert_eq!(controller.state(), State::Cancelled);
        assert!(controller.completed().is_none() && controller.error().is_none());
        assert!(controller.save_new(&fixture.0.join("result.json")).is_err());
        assert!(!fixture.0.join("result.json").exists());
    }

    #[test]
    fn late_cancellation_discards_an_unpublished_success() {
        let fixture = Fixture::new();
        let mut controller = Controller::default();
        controller.start(fixture.task()).unwrap();
        let end = Instant::now() + Duration::from_secs(5);
        while !controller.job.as_ref().unwrap().worker.is_finished() && Instant::now() < end {
            thread::yield_now();
        }
        assert!(controller.job.as_ref().unwrap().worker.is_finished());
        controller.cancel();
        finish(&mut controller);
        assert_eq!(controller.state(), State::Cancelled);
        assert!(controller.completed().is_none());
    }

    #[test]
    fn failures_clear_previous_results_and_allow_an_explicit_new_job() {
        let fixture = Fixture::new();
        let mut controller = Controller::default();
        controller.start(fixture.task()).unwrap();
        finish(&mut controller);
        controller
            .start(Task::Audit(Input {
                report: fixture.0.join("missing.json"),
                csv: Some(fixture.0.join("capture.csv")),
            }))
            .unwrap();
        assert!(controller.completed().is_none());
        finish(&mut controller);
        assert_eq!(controller.state(), State::Failed);
        assert!(controller.error().unwrap().contains("missing.json"));
        controller.start(fixture.task()).unwrap();
        finish(&mut controller);
        assert_eq!(controller.state(), State::Complete);
        assert!(controller.error().is_none());
    }

    #[test]
    fn completed_results_keep_the_original_request_when_editor_copies_change() {
        let fixture = Fixture::new();
        let mut edited = fixture.task();
        let original = edited.clone();
        let execute = edited.clone();
        let (release, wait) = mpsc::channel();
        let mut controller = Controller::default();
        controller
            .launch(edited.clone(), move |stop| {
                wait.recv_timeout(Duration::from_secs(5))?;
                execute.execute(stop)
            })
            .unwrap();
        if let Task::Audit(input) = &mut edited {
            input.report = "different.json".into();
        }
        release.send(()).unwrap();
        finish(&mut controller);
        assert_eq!(controller.completed().unwrap().task, original);
        assert_ne!(controller.completed().unwrap().task, edited);
    }

    #[test]
    fn dropping_the_controller_requests_stop_without_waiting_on_the_worker() {
        let fixture = Fixture::new();
        let (stopped, wait) = mpsc::channel();
        let mut controller = Controller::default();
        controller
            .launch(fixture.task(), move |stop| {
                while !stop.load(Relaxed) {
                    thread::sleep(Duration::from_millis(1));
                }
                stopped.send(()).unwrap();
                anyhow::bail!("cancelled")
            })
            .unwrap();
        drop(controller);
        wait.recv_timeout(Duration::from_secs(5)).unwrap();
    }

    #[test]
    fn background_comparison_uses_the_real_csv_auditor_and_retains_each_trial() {
        let fixture = Fixture::new();
        let mut inputs = Vec::new();
        for (index, scheduler) in [
            crate::model::Scheduler::Deadline,
            crate::model::Scheduler::Relative,
        ]
        .into_iter()
        .enumerate()
        {
            let mut saved: serde_json::Value =
                serde_json::from_slice(&std::fs::read(fixture.0.join("run.json")).unwrap())
                    .unwrap();
            let mut profile: Profile =
                serde_json::from_value(saved["context"]["profile"].clone()).unwrap();
            profile.scheduler = scheduler;
            let csv = fixture.0.join(format!("trial-{index}.csv"));
            let options = RunOptions {
                frontend: Frontend::Cli,
                mode: Mode::Simulate { faults: false },
                duration: Duration::from_secs(1),
                csv: Some(csv.clone()),
                generation: 1,
            };
            saved["context"] =
                serde_json::to_value(RunContext::new(&profile, &options).unwrap()).unwrap();
            saved["scheduler"] = serde_json::to_value(scheduler).unwrap();
            let utc = format!("2026-01-01T00:00:{index:02}Z");
            let fields = saved.as_object_mut().unwrap();
            // Authored host-stall evidence: two exchanges, then a late wake at the duration limit.
            fields.extend(serde_json::json!({"cycles":2,"replies":2,"valid":2,"wkc_mismatches":0,
                "missed_deadlines":998,"cyclic_elapsed_us":1000000,"backend":"Synthetic fixture","expected_wkc":1,
                "send_spacing":{"count":1,"p50_us":1000,"p95_us":1000,"p99_us":1000,"longest_gap_us":1000},
                "receive_spacing":{"count":1,"p50_us":1000,"p95_us":1000,"p99_us":1000,"longest_gap_us":1000},
                "capture":{"selected":2,"written":2,"overruns":0,"parts":1,"utc_start":utc},
                "devices":[{"position":0,"station_address":0,"alias":0,"link_ports":[false,false,false,false],"identity":null,"serial":null,"tx_bytes":1,"rx_bytes":0}],
                "synchronization":null,"pdo_verification":null,"stopped_al":null,"ignored_frames":0,"error":null
            }).as_object().unwrap().clone());
            let report = fixture.0.join(format!("trial-{index}.json"));
            std::fs::write(&report, serde_json::to_vec_pretty(&saved).unwrap()).unwrap();
            std::fs::write(&csv,format!("capture_start_utc,elapsed_us,sample_index,connection_generation,cycle_index,Counter\n{utc},100,1,1,1,1\n{utc},1100,2,1,2,1\n")).unwrap();
            inputs.push(Input {
                report,
                csv: Some(csv),
            });
        }
        let mut controller = Controller::default();
        controller
            .start(Task::Compare {
                inputs,
                audit_csv: true,
            })
            .unwrap();
        finish(&mut controller);
        assert_eq!(
            controller.state(),
            State::Complete,
            "{:?}",
            controller.error()
        );
        let Outcome::Comparison(result) = &controller.completed().unwrap().outcome else {
            panic!("expected comparison")
        };
        assert_eq!(result.trials.len(), 2);
        assert_eq!(result.trials[0].missed_deadlines, 998);
        assert!(
            result
                .csv_audits
                .as_ref()
                .unwrap()
                .iter()
                .all(|a| a.rows == 2)
        );

        let expected = serde_json::to_value(result).unwrap();
        let export = fixture.0.join("comparison.json");
        controller.save_new(&export).unwrap();
        let bytes = std::fs::read(&export).unwrap();
        controller
            .start(Task::InspectComparison {
                file: export.clone(),
            })
            .unwrap();
        finish(&mut controller);
        let output = fixture.0.join("bundle");
        let bundle = Task::BundleComparison {
            file: export.clone(),
            base: None,
            output: output.clone(),
            expected_sha256: benchmark::hash(&bytes),
        };

        // A stale opened comparison cannot start a copy, even if it still parses.
        std::fs::write(&export, [&bytes[..], b"\n"].concat()).unwrap();
        controller.start(bundle.clone()).unwrap();
        assert!(controller.is_bundling() && controller.completed().is_some());
        finish(&mut controller);
        assert_eq!(controller.state(), State::Failed);
        assert!(
            controller
                .error()
                .unwrap()
                .contains("comparison JSON changed")
        );
        assert!(controller.completed().is_some() && !output.exists());
        std::fs::write(&export, &bytes).unwrap();
        assert!(bundle.execute(&AtomicBool::new(true)).is_err());
        assert!(!output.exists());

        controller.start(bundle).unwrap();
        let end = Instant::now() + Duration::from_secs(5);
        while !controller.job.as_ref().unwrap().worker.is_finished() && Instant::now() < end {
            thread::sleep(Duration::from_millis(1));
        }
        assert!(controller.job.as_ref().unwrap().worker.is_finished());
        controller.cancel();
        finish(&mut controller);
        assert_eq!(
            controller.state(),
            State::Complete,
            "{:?}",
            controller.error()
        );
        let completed = controller.bundle().unwrap();
        assert_eq!(completed.directory, std::path::absolute(&output).unwrap());
        assert_eq!(completed.receipt.reports, 2);
        assert_eq!(completed.receipt.csv_parts, 2);
        assert!(controller.completed().is_some());
        assert_eq!(
            std::fs::read(output.join("original-comparison.json")).unwrap(),
            bytes
        );
        assert!(output.join("bundle.json").is_file());
        for trial in ["trial-01", "trial-02"] {
            let directory = output.join(trial);
            std::fs::remove_file(directory.join("run.json")).unwrap();
            std::fs::remove_file(directory.join("capture.csv")).unwrap();
            std::fs::remove_dir(directory).unwrap();
        }
        for name in [
            "original-comparison.json",
            "comparison.json",
            "trials.json",
            "bundle.json",
        ] {
            std::fs::remove_file(output.join(name)).unwrap();
        }
        std::fs::remove_dir(output).unwrap();

        for index in 0..2 {
            std::fs::remove_file(fixture.0.join(format!("trial-{index}.json"))).unwrap();
            std::fs::remove_file(fixture.0.join(format!("trial-{index}.csv"))).unwrap();
        }
        controller
            .start(Task::InspectComparison {
                file: export.clone(),
            })
            .unwrap();
        finish(&mut controller);
        let Outcome::SavedComparison(result) = &controller.completed().unwrap().outcome else {
            panic!("expected saved comparison")
        };
        assert_eq!(result.file, export);
        assert_eq!(result.sha256, benchmark::hash(&bytes));
        assert_eq!(serde_json::to_value(&result.comparison).unwrap(), expected);
        assert!(controller.save_new(&fixture.0.join("copy.json")).is_err());

        controller
            .start(Task::CheckComparisonFiles {
                file: export.clone(),
                base: None,
                expected_sha256: benchmark::hash(&bytes),
            })
            .unwrap();
        finish(&mut controller);
        let Outcome::ComparisonFiles(checked) = &controller.completed().unwrap().outcome else {
            panic!("expected source hash check")
        };
        assert_eq!(checked.report.files.len(), 4);
        assert!(!checked.report.all_match && checked.report.csv_hashes_recorded);
        assert!(
            checked
                .report
                .files
                .iter()
                .all(|entry| entry.status == crate::comparison_files::Status::Missing)
        );
        assert_eq!(checked.saved.sha256, benchmark::hash(&bytes));

        controller
            .start(Task::CheckComparisonFiles {
                file: export,
                base: None,
                expected_sha256: "0".repeat(64),
            })
            .unwrap();
        finish(&mut controller);
        assert_eq!(controller.state(), State::Failed);
        assert!(
            controller
                .error()
                .unwrap()
                .contains("comparison JSON changed")
        );

        let mut unsupported = expected;
        unsupported["schema"] = 99.into();
        let path = fixture.0.join("unsupported-comparison.json");
        std::fs::write(&path, serde_json::to_vec(&unsupported).unwrap()).unwrap();
        controller
            .start(Task::InspectComparison { file: path })
            .unwrap();
        finish(&mut controller);
        assert_eq!(controller.state(), State::Failed);
        assert!(
            controller
                .error()
                .unwrap()
                .contains("unsupported comparison schema 99")
        );
    }

    #[test]
    fn shared_worker_freezes_profile_and_exports_the_cli_file_schema() {
        let fixture = Fixture::new();
        let task = fixture.shared_task();
        let mut edited = task.clone();
        let expected = if let Task::InspectShared {
            file,
            decoding: SharedDecoding::Profile(profile),
        } = &task
        {
            // The CLI's public file-inspection operation is the reference for worker/export parity.
            reader::inspect_file(file, Some(profile))
                .unwrap()
                .inspection
        } else {
            unreachable!()
        };
        let mut controller = Controller::default();
        controller.start(task.clone()).unwrap();
        if let Task::InspectShared {
            file,
            decoding: SharedDecoding::Profile(profile),
        } = &mut edited
        {
            *file = "edited.bin".into();
            profile.name = "Edited after start".into();
            profile.tx[0].name = "Changed mapping".into();
        }
        finish(&mut controller);
        assert_eq!(
            controller.state(),
            State::Complete,
            "{:?}",
            controller.error()
        );
        assert_eq!(controller.completed().unwrap().task, task);
        let Outcome::Shared(report) = &controller.completed().unwrap().outcome else {
            panic!("shared outcome");
        };
        assert!(!report.current_usable && report.observation.is_none());
        let s = report.snapshot.as_ref().unwrap();
        assert!(s.active && s.fresh_at_publication);
        assert_eq!(
            s.latest
                .as_ref()
                .unwrap()
                .data
                .as_ref()
                .unwrap()
                .values
                .as_ref()
                .unwrap()["Counter"],
            "42"
        );
        let out = fixture.0.join("shared-result.json");
        controller.save_new(&out).unwrap();
        let exported = std::fs::read(&out).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&exported).unwrap(),
            serde_json::to_value(expected).unwrap()
        );
        assert!(controller.save_new(&out).is_err());
        assert_eq!(std::fs::read(&out).unwrap(), exported);
        let Task::InspectShared { file, .. } = task else {
            unreachable!()
        };
        controller
            .start(Task::InspectShared {
                file: file.clone(),
                decoding: SharedDecoding::RunReport(fixture.0.join("run.json")),
            })
            .unwrap();
        finish(&mut controller);
        let via_report = serde_json::to_value(&controller.completed().unwrap().outcome).unwrap();
        assert_eq!(
            via_report,
            serde_json::from_slice::<serde_json::Value>(&exported).unwrap()
        );
        controller
            .start(Task::InspectShared {
                file,
                decoding: SharedDecoding::Raw,
            })
            .unwrap();
        finish(&mut controller);
        let Outcome::Shared(raw) = &controller.completed().unwrap().outcome else {
            unreachable!()
        };
        assert!(raw.decoding.is_none());
        assert!(
            raw.snapshot
                .as_ref()
                .unwrap()
                .latest
                .as_ref()
                .unwrap()
                .data
                .as_ref()
                .unwrap()
                .values
                .is_none()
        );
    }

    #[test]
    fn shared_profile_failure_requires_explicit_raw_recovery_and_cancelled_work_publishes_nothing()
    {
        let fixture = Fixture::new();
        let mut task = fixture.shared_task();
        if let Task::InspectShared {
            decoding: SharedDecoding::Profile(profile),
            ..
        } = &mut task
        {
            profile.tx[0].name = "Wrong profile".into();
        }
        let mut controller = Controller::default();
        controller.start(task.clone()).unwrap();
        finish(&mut controller);
        assert_eq!(controller.state(), State::Failed);
        assert!(
            controller
                .error()
                .unwrap()
                .contains("profile hash mismatch")
        );
        assert!(controller.completed().is_none());
        let out = fixture.0.join("shared-result.json");
        assert!(controller.save_new(&out).is_err());
        assert!(!out.exists());
        let Task::InspectShared { file, .. } = task else {
            unreachable!()
        };
        let raw = Task::InspectShared {
            file,
            decoding: SharedDecoding::Raw,
        };
        assert!(
            raw.execute(&AtomicBool::new(true))
                .unwrap_err()
                .to_string()
                .contains("cancelled")
        );
        controller.start(raw).unwrap();
        controller.cancel();
        finish(&mut controller);
        assert_eq!(controller.state(), State::Cancelled);
        assert!(controller.completed().is_none());
        assert!(controller.save_new(&out).is_err());
        controller
            .start(Task::InspectShared {
                file: fixture.0.join("shared.bin"),
                decoding: SharedDecoding::Raw,
            })
            .unwrap();
        finish(&mut controller);
        assert_eq!(controller.state(), State::Complete);
        assert!(
            Task::InspectShared {
                file: PathBuf::new(),
                decoding: SharedDecoding::Raw
            }
            .validate()
            .is_err()
        );
        assert!(
            Task::InspectShared {
                file: "unused.bin".into(),
                decoding: SharedDecoding::RunReport(PathBuf::new())
            }
            .validate()
            .is_err()
        );
    }
}
