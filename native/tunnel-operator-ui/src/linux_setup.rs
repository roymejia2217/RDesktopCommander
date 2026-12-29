//! The GUI never owns service state or writes the provider credential.
//! Polkit authorizes the fixed root backend; stdin is sent only after its
//! bounded readiness handshake. The normal MCP process never receives it.
use eframe::egui::{self, TextBuffer};
use egui::epaint::text::CharIndex;
use jdc_tunnel_operator_ui::InstalledLayout;
use std::any::TypeId;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::ops::Range;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::Duration;
use wait_timeout::ChildExt;
use zeroize::{Zeroize, Zeroizing};

const ROOT: &str = "/opt/r-desktop-commander";
const HELPER: &str = "/opt/r-desktop-commander/rdc-linux-enrollment";
const MAX_KEY: usize = 8192;
const READY: &str = "state=awaiting_input\n";

/// Egui's normal password editor clones TextBuffer::as_str into its undo
/// history. Our buffer returns only a mask, while the true ASCII bytes live
/// in a separate preallocated zeroizing allocation.
struct SecretBuffer {
    bytes: Zeroizing<Vec<u8>>,
    mask: String,
}
impl Default for SecretBuffer {
    fn default() -> Self {
        Self {
            bytes: Zeroizing::new(Vec::with_capacity(MAX_KEY)),
            mask: String::new(),
        }
    }
}
impl SecretBuffer {
    fn valid(&self) -> bool {
        !self.bytes.is_empty()
    }
    fn take_secret(&mut self) -> Zeroizing<Vec<u8>> {
        self.mask.clear();
        std::mem::replace(&mut self.bytes, Zeroizing::new(Vec::with_capacity(MAX_KEY)))
    }
    fn refresh_mask(&mut self) {
        self.mask.clear();
        self.mask.extend(std::iter::repeat_n('*', self.bytes.len()));
    }
}
impl TextBuffer for SecretBuffer {
    fn is_mutable(&self) -> bool {
        true
    }
    fn as_str(&self) -> &str {
        &self.mask
    }
    fn insert_text(&mut self, text: &str, char_index: CharIndex) -> usize {
        if text.is_empty()
            || !text.bytes().all(|b| b.is_ascii_graphic())
            || self.bytes.len() + text.len() > MAX_KEY
            || char_index.0 > self.bytes.len()
        {
            return 0;
        }
        let start = char_index.0;
        let old = self.bytes.len();
        self.bytes.resize(old + text.len(), 0);
        self.bytes.copy_within(start..old, start + text.len());
        self.bytes[start..start + text.len()].copy_from_slice(text.as_bytes());
        self.refresh_mask();
        text.len()
    }
    fn delete_char_range(&mut self, range: Range<CharIndex>) {
        let old = self.bytes.len();
        let start = range.start.0.min(old);
        let end = range.end.0.min(old);
        if end <= start {
            return;
        }
        self.bytes.copy_within(end..old, start);
        let new = old - (end - start);
        self.bytes[new..].zeroize();
        self.bytes.truncate(new);
        self.refresh_mask();
    }
    fn clear(&mut self) {
        self.bytes.as_mut_slice().zeroize();
        self.bytes.clear();
        self.mask.clear();
    }
    fn replace_with(&mut self, text: &str) {
        // Undo/redo contains only masks. Never turn a mask into a credential.
        if text.bytes().all(|b| b == b'*') {
            return;
        }
        if !text.is_empty() && text.len() <= MAX_KEY && text.bytes().all(|b| b.is_ascii_graphic()) {
            self.clear();
            self.insert_text(text, CharIndex(0));
        }
    }
    fn type_id(&self) -> TypeId {
        TypeId::of::<Self>()
    }
}

fn trusted_root_file(path: &Path) -> bool {
    if path.canonicalize().ok().as_deref() != Some(path) {
        return false;
    }
    for (index, part) in path.ancestors().enumerate() {
        let Ok(info) = fs::symlink_metadata(part) else {
            return false;
        };
        if info.uid() != 0
            || info.mode() & 0o022 != 0
            || info.file_type().is_symlink()
            || (index == 0 && (!info.is_file() || info.mode() & 0o111 == 0))
            || (index > 0 && !info.is_dir())
        {
            return false;
        }
    }
    true
}

pub(crate) fn available(layout: Option<&InstalledLayout>) -> bool {
    layout.is_some_and(|layout| layout.root == Path::new(ROOT))
        && trusted_root_file(Path::new(HELPER))
        && trusted_root_file(Path::new("/usr/bin/pkexec"))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EnrollmentState {
    Waiting,
    LocalStarted,
    Disconnected,
    Stopped,
    Denied,
    Unverified,
    RotationConfirmed,
    RotationRejectedPriorRestored,
    RotationUnverifiedPriorRestored,
    RotationRecovered,
    RotationNeedsRecovery,
    RotationDenied,
    RecoveryDenied,
}

fn disconnect_eligible(configured: bool, state: Option<EnrollmentState>) -> bool {
    state != Some(EnrollmentState::Waiting)
        && (configured
            || matches!(
                state,
                Some(EnrollmentState::LocalStarted | EnrollmentState::Unverified)
            ))
}

enum SecretAction {
    Enroll(String),
    Rotate,
}
impl SecretAction {
    fn argument(&self) -> &'static str {
        match self {
            Self::Enroll(_) => "--enroll",
            Self::Rotate => "--rotate",
        }
    }
    fn denied(&self) -> EnrollmentState {
        match self {
            Self::Enroll(_) => EnrollmentState::Denied,
            Self::Rotate => EnrollmentState::RotationDenied,
        }
    }
    fn uncertain(&self) -> EnrollmentState {
        match self {
            Self::Enroll(_) => EnrollmentState::Unverified,
            Self::Rotate => EnrollmentState::RotationNeedsRecovery,
        }
    }
    fn valid(&self, secret: &[u8]) -> bool {
        (match self {
            Self::Enroll(id) => super::valid_tunnel_id(id),
            Self::Rotate => true,
        }) && !secret.is_empty()
            && secret.len() <= MAX_KEY
            && secret.iter().all(u8::is_ascii_graphic)
    }
    fn write_input(&self, mut input: impl Write, secret: &[u8]) -> std::io::Result<()> {
        if let Self::Enroll(id) = self {
            input.write_all(id.as_bytes())?;
            input.write_all(b"\n")?;
        }
        input.write_all(secret)
    }
}

fn secret_result(action: &SecretAction, line: &str, code: Option<i32>) -> EnrollmentState {
    match (action, line, code) {
        (SecretAction::Enroll(_), "state=local_service_started_remote_unverified\n", Some(0)) => {
            EnrollmentState::LocalStarted
        }
        (SecretAction::Rotate, "state=rotation_confirmed_remote_unverified\n", Some(0)) => {
            EnrollmentState::RotationConfirmed
        }
        (SecretAction::Rotate, "state=rotation_rejected_prior_restored\n", Some(2)) => {
            EnrollmentState::RotationRejectedPriorRestored
        }
        (SecretAction::Rotate, "state=rotation_unverified_prior_restored\n", Some(2)) => {
            EnrollmentState::RotationUnverifiedPriorRestored
        }
        (_, "state=denied\n", Some(1)) | (_, "", Some(126 | 127)) => action.denied(),
        _ => action.uncertain(),
    }
}

fn reap_later(mut child: Child) {
    // Once polkit may have elevated this process, never kill or blindly retry
    // an uncertain mutation. The backend is responsible for its own deadlines.
    std::thread::spawn(move || {
        let _ = child.wait();
    });
}

fn read_bounded_line(reader: &mut impl BufRead) -> Option<String> {
    let mut line = String::new();
    let count = reader.take(256).read_line(&mut line).ok()?;
    if count == 0 {
        return Some(String::new());
    }
    if count >= 256 || !line.ends_with('\n') {
        return None;
    }
    Some(line)
}

fn run_secret_operation(
    layout: InstalledLayout,
    action: SecretAction,
    secret: Zeroizing<Vec<u8>>,
) -> EnrollmentState {
    if !available(Some(&layout)) || !action.valid(&secret) {
        return action.denied();
    }
    let Ok(mut child) = Command::new("/usr/bin/pkexec")
        .args(["--disable-internal-agent", HELPER, action.argument()])
        .current_dir(ROOT)
        .env_remove("NODE_OPTIONS")
        .env_remove("NODE_PATH")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return action.denied();
    };
    let Some(stdout) = child.stdout.take() else {
        reap_later(child);
        return action.uncertain();
    };
    let (send, receive) = mpsc::sync_channel(2);
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let first = read_bounded_line(&mut reader);
        let ready = first.as_deref() == Some(READY);
        if send.send(first).is_ok() && ready {
            let _ = send.send(read_bounded_line(&mut reader));
        }
    });
    let Ok(Some(first)) = receive.recv_timeout(Duration::from_secs(120)) else {
        drop(child.stdin.take());
        reap_later(child);
        return action.uncertain();
    };
    if first != READY {
        drop(child.stdin.take());
        let result = match child.wait_timeout(Duration::from_secs(5)) {
            Ok(Some(status))
                if matches!(
                    (first.as_str(), status.code()),
                    ("state=denied\n", Some(1)) | ("", Some(126 | 127))
                ) =>
            {
                action.denied()
            }
            Ok(Some(_)) => action.uncertain(),
            _ => {
                reap_later(child);
                action.uncertain()
            }
        };
        return result;
    }
    let wrote = child
        .stdin
        .take()
        .is_some_and(|stdin| action.write_input(stdin, &secret).is_ok());
    drop(secret);
    if !wrote {
        reap_later(child);
        return action.uncertain();
    }
    let Ok(Some(last)) = receive.recv_timeout(Duration::from_secs(360)) else {
        reap_later(child);
        return action.uncertain();
    };
    match child.wait_timeout(Duration::from_secs(5)) {
        Ok(Some(status)) => secret_result(&action, &last, status.code()),
        _ => {
            reap_later(child);
            action.uncertain()
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LocalAction {
    Start,
    Stop,
    Restart,
    Disconnect,
    Recover,
}

impl LocalAction {
    fn argument(self) -> &'static str {
        match self {
            Self::Start => "--start",
            Self::Stop => "--stop",
            Self::Restart => "--restart",
            Self::Disconnect => "--disconnect",
            Self::Recover => "--recover",
        }
    }
    fn confirmation(self) -> &'static str {
        match self {
            Self::Start => "Start the tunnel and enable automatic startup?",
            Self::Stop => {
                "Stop the tunnel and disable automatic startup? Credentials are kept. Active remote work will be interrupted."
            }
            Self::Restart => "Restart the tunnel? Active remote work will be interrupted.",
            Self::Disconnect => {
                "Stop the protected tunnel and remove its local API key? This does not revoke the key in your OpenAI account."
            }
            Self::Recover => {
                "Recover the interrupted key change? Active remote work may be interrupted."
            }
        }
    }
    fn completed(self) -> EnrollmentState {
        match self {
            Self::Start | Self::Restart => EnrollmentState::LocalStarted,
            Self::Stop => EnrollmentState::Stopped,
            Self::Disconnect => EnrollmentState::Disconnected,
            Self::Recover => EnrollmentState::RotationRecovered,
        }
    }
    fn uncertain(self) -> EnrollmentState {
        if self == Self::Recover {
            EnrollmentState::RotationNeedsRecovery
        } else {
            EnrollmentState::Unverified
        }
    }
    fn denied(self) -> EnrollmentState {
        if self == Self::Recover {
            EnrollmentState::RecoveryDenied
        } else {
            EnrollmentState::Denied
        }
    }
}

fn local_action_result(action: LocalAction, line: &str, code: Option<i32>) -> EnrollmentState {
    match (line, code) {
        ("state=operation_complete\n", Some(0)) if action != LocalAction::Recover => {
            action.completed()
        }
        ("state=rotation_recovered_provider_unverified\n", Some(0))
            if action == LocalAction::Recover =>
        {
            action.completed()
        }
        ("state=denied\n", Some(1)) | ("", Some(126 | 127)) => action.denied(),
        _ => action.uncertain(),
    }
}

fn run_local_action(layout: InstalledLayout, action: LocalAction) -> EnrollmentState {
    if !available(Some(&layout)) {
        return action.denied();
    }
    let Ok(mut child) = Command::new("/usr/bin/pkexec")
        .args(["--disable-internal-agent", HELPER, action.argument()])
        .current_dir(ROOT)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return action.denied();
    };
    let Some(stdout) = child.stdout.take() else {
        reap_later(child);
        return action.uncertain();
    };
    let (send, receive) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let _ = send.send(read_bounded_line(&mut BufReader::new(stdout)));
    });
    let Ok(Some(line)) = receive.recv_timeout(Duration::from_secs(300)) else {
        reap_later(child);
        return action.uncertain();
    };
    match child.wait_timeout(Duration::from_secs(5)) {
        Ok(Some(status)) => local_action_result(action, &line, status.code()),
        _ => {
            reap_later(child);
            action.uncertain()
        }
    }
}

pub fn configured() -> bool {
    fs::symlink_metadata("/etc/rdc/tunnel").is_ok()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Confirmation {
    Local(LocalAction),
    Rotate,
}

impl Confirmation {
    fn prompt(self) -> &'static str {
        match self {
            Self::Local(action) => action.confirmation(),
            Self::Rotate => {
                "Replace the runtime API key? The tunnel will be temporarily interrupted. The old key is kept if the replacement cannot be verified."
            }
        }
    }
}

// An uncertain rotation remains recoverable even if a later authorization
// prompt is denied. Never clear this flag on ordinary status refresh or denial.
fn rotation_needs_recovery(previous: bool, state: EnrollmentState) -> bool {
    match state {
        EnrollmentState::RotationNeedsRecovery => true,
        EnrollmentState::RotationConfirmed
        | EnrollmentState::RotationRejectedPriorRestored
        | EnrollmentState::RotationUnverifiedPriorRestored
        | EnrollmentState::RotationRecovered => false,
        _ => previous,
    }
}

#[derive(Default)]
pub struct LinuxSetup {
    secret: SecretBuffer,
    operation: Option<Receiver<EnrollmentState>>,
    uncertain_result: Option<EnrollmentState>,
    state: Option<EnrollmentState>,
    confirm_action: Option<Confirmation>,
    rotation_open: bool,
    needs_recovery: bool,
}

impl LinuxSetup {
    pub fn clear_secret(&mut self) {
        self.secret.clear();
        self.rotation_open = false;
        if self.confirm_action == Some(Confirmation::Rotate) {
            self.confirm_action = None;
        }
    }

    pub fn collect(&mut self) -> bool {
        let Some(receiver) = &self.operation else {
            return false;
        };
        let result = match receiver.try_recv() {
            Ok(result) => result,
            Err(TryRecvError::Disconnected) => {
                self.uncertain_result.unwrap_or(EnrollmentState::Unverified)
            }
            Err(TryRecvError::Empty) => return false,
        };
        self.state = Some(result);
        self.needs_recovery = rotation_needs_recovery(self.needs_recovery, result);
        self.operation = None;
        self.uncertain_result = None;
        true
    }

    fn launch(
        &mut self,
        ctx: &egui::Context,
        uncertain: EnrollmentState,
        operation: impl FnOnce() -> EnrollmentState + Send + 'static,
    ) {
        let (sender, receiver) = mpsc::sync_channel(1);
        self.operation = Some(receiver);
        self.uncertain_result = Some(uncertain);
        self.state = Some(EnrollmentState::Waiting);
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = sender.send(operation());
            ctx.request_repaint();
        });
    }

    fn show_secret_field(&mut self, ui: &mut egui::Ui, label: &str, enabled: bool) {
        let label = ui.label(label);
        let field_width = ui.available_width().min(440.0);
        let edit = ui
            .add_enabled_ui(enabled, |ui| {
                super::appearance::credential_field_style(ui);
                egui::TextEdit::singleline(&mut self.secret)
                    .desired_width(field_width)
                    .password(true)
                    .hint_text("Enter your runtime API key")
                    .show(ui)
            })
            .inner;
        // Only masked text reached the undoer, but there is no useful undo
        // history for a secret. Clear it every frame.
        let mut state = edit.state;
        state.clear_undoer();
        let response = egui::Response::clone(&edit.response).labelled_by(label.id);
        egui::TextEdit::store_state(ui.ctx(), response.id, state);
    }

    pub fn show(&mut self, ui: &mut egui::Ui, layout: Option<&InstalledLayout>, id: &str) {
        if !available(layout) {
            self.clear_secret();
            ui.weak("Protected connection setup is not installed in this build.");
            return;
        }
        self.show_available(ui, layout, id, configured());
    }

    fn show_available(
        &mut self,
        ui: &mut egui::Ui,
        layout: Option<&InstalledLayout>,
        id: &str,
        configured: bool,
    ) {
        let busy = self.operation.is_some() || self.confirm_action.is_some();
        if !configured {
            let locked =
                busy || matches!(
                    self.state,
                    Some(
                        EnrollmentState::LocalStarted
                            | EnrollmentState::Unverified
                            | EnrollmentState::RotationNeedsRecovery
                    )
                ) || self.needs_recovery;
            self.show_secret_field(ui, "Runtime API key", !locked);
            let allowed = !locked && super::valid_tunnel_id(id) && self.secret.valid();
            if ui
                .add_enabled(allowed, egui::Button::new("Connect"))
                .clicked()
            {
                let Some(layout) = layout.cloned() else {
                    return;
                };
                let action = SecretAction::Enroll(id.to_owned());
                let secret = self.secret.take_secret();
                self.launch(ui.ctx(), action.uncertain(), move || {
                    run_secret_operation(layout, action, secret)
                });
            }
        } else {
            if !self.rotation_open {
                self.clear_secret();
            }
            ui.label("Credentials are configured. The API key is not displayed.");
            ui.add_space(6.0);
            let routine_enabled = !busy
                && !self.needs_recovery
                && self.state != Some(EnrollmentState::Unverified)
                && !self.rotation_open;
            ui.horizontal_wrapped(|ui| {
                for (label, action) in [
                    ("Start", LocalAction::Start),
                    ("Stop", LocalAction::Stop),
                    ("Restart", LocalAction::Restart),
                ] {
                    if ui
                        .add_enabled(routine_enabled, egui::Button::new(label))
                        .clicked()
                    {
                        self.confirm_action = Some(Confirmation::Local(action));
                    }
                }
            });
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(
                        routine_enabled && self.confirm_action.is_none(),
                        egui::Button::new("Replace API key"),
                    )
                    .clicked()
                {
                    self.rotation_open = true;
                    self.secret.clear();
                }
                // The transaction marker is intentionally root-only. Leave
                // recovery reachable after GUI restarts, even if it cannot
                // see whether a transaction is pending.
                if ui
                    .add_enabled(
                        !busy && self.confirm_action.is_none(),
                        egui::Button::new("Recover interrupted key change"),
                    )
                    .clicked()
                {
                    self.clear_secret();
                    self.confirm_action = Some(Confirmation::Local(LocalAction::Recover));
                }
            });
            if self.rotation_open {
                self.show_secret_field(ui, "New runtime API key", !busy);
                if self.confirm_action.is_none() {
                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .add_enabled(
                                !busy && self.secret.valid(),
                                egui::Button::new("Review key replacement"),
                            )
                            .clicked()
                        {
                            self.confirm_action = Some(Confirmation::Rotate);
                        }
                        if ui.add_enabled(!busy, egui::Button::new("Cancel")).clicked() {
                            self.clear_secret();
                        }
                    });
                }
            }
        }

        let can_disconnect = disconnect_eligible(configured, self.state)
            && self.confirm_action.is_none()
            && !self.rotation_open
            && !self.needs_recovery;
        if (configured || can_disconnect)
            && ui
                .add_enabled(
                    can_disconnect,
                    egui::Button::new("Disconnect and remove local credentials"),
                )
                .clicked()
        {
            self.confirm_action = Some(Confirmation::Local(LocalAction::Disconnect));
        }
        if let Some(confirmation) = self.confirm_action {
            ui.label(confirmation.prompt());
            ui.horizontal(|ui| {
                let ready = self.operation.is_none()
                    && match confirmation {
                        Confirmation::Rotate => {
                            self.secret.valid() && self.rotation_open && !self.needs_recovery
                        }
                        Confirmation::Local(_) => true,
                    };
                if ui
                    .add_enabled(ready, egui::Button::new("Confirm"))
                    .clicked()
                {
                    self.confirm_action = None;
                    let Some(layout) = layout.cloned() else {
                        return;
                    };
                    match confirmation {
                        Confirmation::Rotate => {
                            let secret = self.secret.take_secret();
                            self.rotation_open = false;
                            self.launch(
                                ui.ctx(),
                                EnrollmentState::RotationNeedsRecovery,
                                move || run_secret_operation(layout, SecretAction::Rotate, secret),
                            );
                        }
                        Confirmation::Local(action) => {
                            self.clear_secret();
                            self.launch(ui.ctx(), action.uncertain(), move || {
                                run_local_action(layout, action)
                            });
                        }
                    }
                }
                if ui.button("Cancel").clicked() {
                    self.confirm_action = None;
                    if confirmation == Confirmation::Rotate {
                        self.clear_secret();
                    }
                }
            });
        }
        match self.state {
            Some(EnrollmentState::Waiting) => {
                ui.spinner();
                ui.label(
                    "Approve the local administrator prompt. This operation may take a moment.",
                );
                ui.ctx().request_repaint_after(Duration::from_millis(250));
            }
            // Current health is rendered by the parent observation, not historical enrollment.
            Some(EnrollmentState::LocalStarted) => {}
            Some(EnrollmentState::Disconnected) => {
                ui.label("Local tunnel and stored credential removed.");
            }
            Some(EnrollmentState::Stopped) => {
                ui.label("Tunnel stopped. Automatic startup is disabled; credentials are kept.");
            }
            Some(EnrollmentState::Denied) => {
                ui.label(if configured {
                    "Operation denied or cancelled. If a key change was interrupted, use recovery."
                } else {
                    "Configuration was denied or cancelled. Enter the key again to retry."
                });
            }
            Some(EnrollmentState::Unverified) => {
                ui.label("Configuration outcome is unverified. Check current diagnostics before retrying.");
            }
            Some(EnrollmentState::RotationConfirmed) => {
                ui.label("Replacement key verified by the provider. Test the ChatGPT connector to confirm remote access.");
            }
            Some(EnrollmentState::RotationRejectedPriorRestored) => {
                ui.label("The provider rejected the replacement. The previous local key and service settings were restored; its provider validity is unverified.");
            }
            Some(EnrollmentState::RotationUnverifiedPriorRestored) => {
                ui.label("The replacement could not be verified. The previous local key and service settings were restored; its provider validity is unverified.");
            }
            Some(EnrollmentState::RotationRecovered) => {
                ui.label("Interrupted key change recovered. Check current tunnel status; provider validity is unverified.");
            }
            Some(EnrollmentState::RotationNeedsRecovery) => {
                ui.colored_label(ui.visuals().error_fg_color, "Key change outcome is uncertain. Recover the interrupted change before starting another operation.");
            }
            Some(EnrollmentState::RotationDenied) => {
                ui.label("Key replacement denied or cancelled. Enter the new key again to retry.");
            }
            Some(EnrollmentState::RecoveryDenied) => {
                ui.label("Recovery denied, cancelled, or no interrupted change exists. Check current status.");
            }
            None => {
                ui.label("The protected service stores the key. MCP runs under your account.");
            }
        }
        if self.needs_recovery && self.state == Some(EnrollmentState::RecoveryDenied) {
            ui.colored_label(
                ui.visuals().error_fg_color,
                "The earlier key change still needs recovery.",
            );
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn lifecycle_acknowledgements_are_action_specific_and_fail_closed() {
        for (action, expected) in [
            (LocalAction::Start, EnrollmentState::LocalStarted),
            (LocalAction::Stop, EnrollmentState::Stopped),
            (LocalAction::Restart, EnrollmentState::LocalStarted),
            (LocalAction::Disconnect, EnrollmentState::Disconnected),
        ] {
            assert_eq!(
                local_action_result(action, "state=operation_complete\n", Some(0)),
                expected
            );
            assert_eq!(
                local_action_result(action, "state=operation_complete\n", Some(1)),
                EnrollmentState::Unverified
            );
            assert_eq!(
                local_action_result(
                    action,
                    "state=local_service_started_remote_unverified\n",
                    Some(0)
                ),
                EnrollmentState::Unverified
            );
            assert_eq!(
                local_action_result(action, "state=requires_inspection\n", Some(2)),
                EnrollmentState::Unverified
            );
            assert_eq!(
                local_action_result(action, "", Some(126)),
                EnrollmentState::Denied
            );
        }
    }
    #[test]
    fn fresh_install_does_not_offer_disconnect_but_uncertain_state_can_recover() {
        assert!(!disconnect_eligible(false, None));
        assert!(!disconnect_eligible(
            false,
            Some(EnrollmentState::Disconnected)
        ));
        assert!(!disconnect_eligible(true, Some(EnrollmentState::Waiting)));
        assert!(disconnect_eligible(true, None));
        assert!(disconnect_eligible(
            false,
            Some(EnrollmentState::Unverified)
        ));
        assert!(disconnect_eligible(
            false,
            Some(EnrollmentState::LocalStarted)
        ));
    }

    use super::*;
    #[test]
    fn secret_buffer_only_exposes_mask_to_egui_and_zeroizes_deleted_bytes() {
        let mut buffer = SecretBuffer::default();
        assert_eq!(buffer.insert_text("synthetic-key", CharIndex(0)), 13);
        assert_eq!(buffer.as_str(), "*************");
        buffer.delete_char_range(CharIndex(0)..CharIndex(10));
        assert_eq!(buffer.as_str(), "***");
        assert_eq!(&*buffer.take_secret(), b"key");
        assert!(!buffer.valid());
        assert_eq!(buffer.insert_text("bad key", CharIndex(0)), 0);
        assert_eq!(buffer.insert_text("test\n", CharIndex(0)), 0);
    }
    #[test]
    fn rotation_receipts_are_exact_and_distinguish_rollback_from_uncertainty() {
        let action = SecretAction::Rotate;
        for (receipt, code, expected) in [
            (
                "state=rotation_confirmed_remote_unverified\n",
                0,
                EnrollmentState::RotationConfirmed,
            ),
            (
                "state=rotation_rejected_prior_restored\n",
                2,
                EnrollmentState::RotationRejectedPriorRestored,
            ),
            (
                "state=rotation_unverified_prior_restored\n",
                2,
                EnrollmentState::RotationUnverifiedPriorRestored,
            ),
            (
                "state=requires_inspection\n",
                2,
                EnrollmentState::RotationNeedsRecovery,
            ),
            ("state=denied\n", 1, EnrollmentState::RotationDenied),
            (
                "state=local_service_started_remote_unverified\n",
                0,
                EnrollmentState::RotationNeedsRecovery,
            ),
            (
                "state=rotation_confirmed_remote_unverified\n",
                2,
                EnrollmentState::RotationNeedsRecovery,
            ),
            (
                "state=rotation_rejected_prior_restored\n",
                0,
                EnrollmentState::RotationNeedsRecovery,
            ),
            (
                "state=operation_complete\n",
                0,
                EnrollmentState::RotationNeedsRecovery,
            ),
        ] {
            assert_eq!(secret_result(&action, receipt, Some(code)), expected);
        }
        assert_eq!(
            secret_result(&action, "", Some(126)),
            EnrollmentState::RotationDenied
        );
        assert_eq!(
            local_action_result(
                LocalAction::Recover,
                "state=rotation_recovered_provider_unverified\n",
                Some(0)
            ),
            EnrollmentState::RotationRecovered
        );
        assert_eq!(
            local_action_result(LocalAction::Recover, "state=operation_complete\n", Some(0)),
            EnrollmentState::RotationNeedsRecovery
        );
        assert_eq!(
            local_action_result(LocalAction::Recover, "state=denied\n", Some(1)),
            EnrollmentState::RecoveryDenied
        );
        assert_eq!(
            local_action_result(
                LocalAction::Start,
                "state=rotation_recovered_provider_unverified\n",
                Some(0)
            ),
            EnrollmentState::Unverified
        );
    }

    #[test]
    fn rotate_only_writes_valid_key_bytes_without_tunnel_id_or_delimiter() {
        let mut input = Vec::new();
        let action = SecretAction::Rotate;
        assert!(action.valid(b"synthetic-key"));
        assert!(!action.valid(b""));
        assert!(!action.valid(b"invalid key"));
        assert!(!action.valid(b"invalid\nkey"));
        assert!(action.valid(&vec![b'x'; MAX_KEY]));
        assert!(!action.valid(&vec![b'x'; MAX_KEY + 1]));
        action.write_input(&mut input, b"synthetic-key").unwrap();
        assert_eq!(input, b"synthetic-key");
        input.clear();
        SecretAction::Enroll("tunnel_fixture".to_owned())
            .write_input(&mut input, b"synthetic-key")
            .unwrap();
        assert_eq!(input, b"tunnel_fixture\nsynthetic-key");
    }

    #[test]
    fn uncertain_rotation_stays_blocked_after_recovery_is_denied() {
        let pending = rotation_needs_recovery(false, EnrollmentState::RotationNeedsRecovery);
        assert!(pending);
        assert!(rotation_needs_recovery(
            pending,
            EnrollmentState::RecoveryDenied
        ));
        assert!(!rotation_needs_recovery(
            false,
            EnrollmentState::RecoveryDenied
        ));
        for terminal in [
            EnrollmentState::RotationConfirmed,
            EnrollmentState::RotationRejectedPriorRestored,
            EnrollmentState::RotationUnverifiedPriorRestored,
            EnrollmentState::RotationRecovered,
        ] {
            assert!(!rotation_needs_recovery(pending, terminal));
        }
    }

    #[test]
    fn native_rotation_editor_requires_confirmation_and_hides_secret() {
        use egui::Role;
        use egui_kittest::{
            Harness,
            kittest::{NodeT as _, Queryable as _},
        };
        let mut setup = LinuxSetup::default();
        let mut harness = Harness::builder()
            .with_size(egui::vec2(650.0, 460.0))
            .build_ui(|ui| setup.show_available(ui, None, "", true));
        assert!(harness.query_by_role(Role::PasswordInput).is_none());
        harness.get_by_label("Replace API key").click_accesskit();
        harness.run();
        assert!(
            harness
                .get_by_label("Review key replacement")
                .accesskit_node()
                .is_disabled()
        );
        harness.get_by_role(Role::PasswordInput).focus();
        harness.run();
        harness
            .get_by_role(Role::PasswordInput)
            .type_text("synthetic-key");
        harness.run();
        let field = harness.get_by_role(Role::PasswordInput);
        assert!(!field.value().unwrap_or_default().contains("synthetic-key"));
        assert!(
            !harness
                .get_by_label("Review key replacement")
                .accesskit_node()
                .is_disabled()
        );
        assert!(harness.query_by_label("Confirm").is_none());
        harness
            .get_by_label("Review key replacement")
            .click_accesskit();
        harness.run();
        harness.get_by_label(Confirmation::Rotate.prompt());
        harness.get_by_label("Confirm");
        harness.get_by_label("Cancel").click_accesskit();
        harness.run();
        assert!(harness.query_by_role(Role::PasswordInput).is_none());
        assert!(harness.query_by_label("Confirm").is_none());
        drop(harness);
        assert!(!setup.secret.valid());
        assert!(setup.operation.is_none());
    }

    #[test]
    fn native_uncertain_rotation_keeps_recovery_reachable_and_blocks_mutations() {
        use egui_kittest::{
            Harness,
            kittest::{NodeT as _, Queryable as _},
        };
        let mut setup = LinuxSetup {
            state: Some(EnrollmentState::RotationNeedsRecovery),
            needs_recovery: true,
            ..Default::default()
        };
        let mut harness = Harness::builder()
            .with_size(egui::vec2(650.0, 460.0))
            .build_ui(|ui| setup.show_available(ui, None, "", true));
        for label in [
            "Start",
            "Stop",
            "Restart",
            "Replace API key",
            "Disconnect and remove local credentials",
        ] {
            assert!(
                harness.get_by_label(label).accesskit_node().is_disabled(),
                "{label}"
            );
        }
        assert!(
            !harness
                .get_by_label("Recover interrupted key change")
                .accesskit_node()
                .is_disabled()
        );
        harness
            .get_by_label("Recover interrupted key change")
            .click_accesskit();
        harness.run();
        harness.get_by_label(LocalAction::Recover.confirmation());
        harness.get_by_label("Confirm");
        assert!(harness.query_by_label("New runtime API key").is_none());
        harness.get_by_label("Cancel").click_accesskit();
        harness.run();
        assert!(harness.query_by_label("Confirm").is_none());
    }

    #[test]
    fn only_exact_backend_result_confirms_local_start() {
        assert_eq!(
            secret_result(
                &SecretAction::Enroll("tunnel_fixture".to_owned()),
                "state=local_service_started_remote_unverified\n",
                Some(0)
            ),
            EnrollmentState::LocalStarted
        );
        assert_eq!(
            secret_result(
                &SecretAction::Enroll("tunnel_fixture".to_owned()),
                "state=local_service_started_remote_unverified\n",
                Some(1)
            ),
            EnrollmentState::Unverified
        );
        assert_eq!(
            secret_result(
                &SecretAction::Enroll("tunnel_fixture".to_owned()),
                "",
                Some(126)
            ),
            EnrollmentState::Denied
        );
        assert_eq!(
            secret_result(
                &SecretAction::Enroll("tunnel_fixture".to_owned()),
                "state=requires_inspection\n",
                Some(2)
            ),
            EnrollmentState::Unverified
        );
    }
}
