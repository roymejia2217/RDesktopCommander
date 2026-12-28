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
}

fn disconnect_eligible(configured: bool, state: Option<EnrollmentState>) -> bool {
    state != Some(EnrollmentState::Waiting)
        && (configured
            || matches!(
                state,
                Some(EnrollmentState::LocalStarted | EnrollmentState::Unverified)
            ))
}

fn result_from(line: &str, code: Option<i32>) -> EnrollmentState {
    match (line, code) {
        ("state=local_service_started_remote_unverified\n", Some(0)) => {
            EnrollmentState::LocalStarted
        }
        ("state=denied\n", Some(1)) | ("", Some(126 | 127)) => EnrollmentState::Denied,
        _ => EnrollmentState::Unverified,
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

fn run_enrollment(
    layout: InstalledLayout,
    id: String,
    secret: Zeroizing<Vec<u8>>,
) -> EnrollmentState {
    if !available(Some(&layout))
        || !super::valid_tunnel_id(&id)
        || secret.is_empty()
        || secret.len() > MAX_KEY
        || !secret.iter().all(u8::is_ascii_graphic)
    {
        return EnrollmentState::Denied;
    }
    let Ok(mut child) = Command::new("/usr/bin/pkexec")
        .args(["--disable-internal-agent", HELPER, "--enroll"])
        .current_dir(ROOT)
        .env_remove("NODE_OPTIONS")
        .env_remove("NODE_PATH")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return EnrollmentState::Denied;
    };
    let Some(stdout) = child.stdout.take() else {
        reap_later(child);
        return EnrollmentState::Unverified;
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
        return EnrollmentState::Unverified;
    };
    if first != READY {
        drop(child.stdin.take());
        let result = match child.wait_timeout(Duration::from_secs(5)) {
            Ok(Some(status)) => result_from(&first, status.code()),
            _ => {
                reap_later(child);
                EnrollmentState::Unverified
            }
        };
        return result;
    }
    let wrote = child.stdin.take().is_some_and(|mut stdin| {
        stdin
            .write_all(id.as_bytes())
            .and_then(|_| stdin.write_all(b"\n"))
            .and_then(|_| stdin.write_all(&secret))
            .is_ok()
    });
    drop(secret);
    if !wrote {
        reap_later(child);
        return EnrollmentState::Unverified;
    }
    let Ok(Some(last)) = receive.recv_timeout(Duration::from_secs(360)) else {
        reap_later(child);
        return EnrollmentState::Unverified;
    };
    match child.wait_timeout(Duration::from_secs(5)) {
        Ok(Some(status)) => result_from(&last, status.code()),
        _ => {
            reap_later(child);
            EnrollmentState::Unverified
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LocalAction {
    Start,
    Stop,
    Restart,
    Disconnect,
}

impl LocalAction {
    fn argument(self) -> &'static str {
        match self {
            Self::Start => "--start",
            Self::Stop => "--stop",
            Self::Restart => "--restart",
            Self::Disconnect => "--disconnect",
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
        }
    }
    fn completed(self) -> EnrollmentState {
        match self {
            Self::Start | Self::Restart => EnrollmentState::LocalStarted,
            Self::Stop => EnrollmentState::Stopped,
            Self::Disconnect => EnrollmentState::Disconnected,
        }
    }
}

fn local_action_result(action: LocalAction, line: &str, code: Option<i32>) -> EnrollmentState {
    match (line, code) {
        ("state=operation_complete\n", Some(0)) => action.completed(),
        ("state=denied\n", Some(1)) | ("", Some(126 | 127)) => EnrollmentState::Denied,
        _ => EnrollmentState::Unverified,
    }
}

fn run_local_action(layout: InstalledLayout, action: LocalAction) -> EnrollmentState {
    if !available(Some(&layout)) {
        return EnrollmentState::Denied;
    }
    let Ok(mut child) = Command::new("/usr/bin/pkexec")
        .args(["--disable-internal-agent", HELPER, action.argument()])
        .current_dir(ROOT)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return EnrollmentState::Denied;
    };
    let Some(stdout) = child.stdout.take() else {
        reap_later(child);
        return EnrollmentState::Unverified;
    };
    let (send, receive) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let _ = send.send(read_bounded_line(&mut BufReader::new(stdout)));
    });
    let Ok(Some(line)) = receive.recv_timeout(Duration::from_secs(300)) else {
        reap_later(child);
        return EnrollmentState::Unverified;
    };
    match child.wait_timeout(Duration::from_secs(5)) {
        Ok(Some(status)) => local_action_result(action, &line, status.code()),
        _ => {
            reap_later(child);
            EnrollmentState::Unverified
        }
    }
}

pub fn configured() -> bool {
    fs::symlink_metadata("/etc/rdc/tunnel").is_ok()
}

#[derive(Default)]
pub struct LinuxSetup {
    secret: SecretBuffer,
    operation: Option<Receiver<EnrollmentState>>,
    state: Option<EnrollmentState>,
    confirm_action: Option<LocalAction>,
}
impl LinuxSetup {
    pub fn clear_secret(&mut self) {
        self.secret.clear();
    }
    pub fn collect(&mut self) -> bool {
        let Some(receiver) = &self.operation else {
            return false;
        };
        match receiver.try_recv() {
            Ok(result) => {
                self.state = Some(result);
                self.operation = None;
                true
            }
            Err(TryRecvError::Disconnected) => {
                self.state = Some(EnrollmentState::Unverified);
                self.operation = None;
                true
            }
            Err(TryRecvError::Empty) => false,
        }
    }
    pub fn show(&mut self, ui: &mut egui::Ui, layout: Option<&InstalledLayout>, id: &str) {
        if !available(layout) {
            self.clear_secret();
            ui.weak("Protected connection setup is not installed in this build.");
            return;
        }
        let configured = configured();
        let locked = configured
            || self.confirm_action.is_some()
            || matches!(
                self.state,
                Some(
                    EnrollmentState::Waiting
                        | EnrollmentState::LocalStarted
                        | EnrollmentState::Unverified
                )
            );
        if !configured {
            let label = ui.label("Runtime API key");
            let field_width = ui.available_width().min(440.0);
            let edit = ui
                .add_enabled_ui(!locked, |ui| {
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
            let allowed = !locked && super::valid_tunnel_id(id) && self.secret.valid();
            if ui
                .add_enabled(allowed, egui::Button::new("Connect"))
                .clicked()
            {
                let Some(layout) = layout.cloned() else {
                    return;
                };
                let id = id.to_owned();
                let secret = self.secret.take_secret();
                let (sender, receiver) = mpsc::sync_channel(1);
                self.operation = Some(receiver);
                self.state = Some(EnrollmentState::Waiting);
                let ctx = ui.ctx().clone();
                std::thread::spawn(move || {
                    let _ = sender.send(run_enrollment(layout, id, secret));
                    ctx.request_repaint();
                });
            }
        } else {
            self.clear_secret();
            ui.label("Credentials are configured. The API key is not displayed.");
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                let enabled = self.operation.is_none()
                    && self.confirm_action.is_none()
                    && self.state != Some(EnrollmentState::Unverified);
                for (label, action) in [
                    ("Start", LocalAction::Start),
                    ("Stop", LocalAction::Stop),
                    ("Restart", LocalAction::Restart),
                ] {
                    if ui.add_enabled(enabled, egui::Button::new(label)).clicked() {
                        self.confirm_action = Some(action);
                    }
                }
            });
        }
        let can_disconnect =
            disconnect_eligible(configured, self.state) && self.confirm_action.is_none();
        if (configured || can_disconnect)
            && ui
                .add_enabled(
                    can_disconnect,
                    egui::Button::new("Disconnect and remove local credentials"),
                )
                .clicked()
        {
            self.confirm_action = Some(LocalAction::Disconnect);
        }
        if let Some(action) = self.confirm_action {
            ui.label(action.confirmation());
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(self.operation.is_none(), egui::Button::new("Confirm"))
                    .clicked()
                {
                    self.confirm_action = None;
                    self.clear_secret();
                    let Some(layout) = layout.cloned() else {
                        return;
                    };
                    let (sender, receiver) = mpsc::sync_channel(1);
                    self.operation = Some(receiver);
                    self.state = Some(EnrollmentState::Waiting);
                    let ctx = ui.ctx().clone();
                    std::thread::spawn(move || {
                        let _ = sender.send(run_local_action(layout, action));
                        ctx.request_repaint();
                    });
                }
                if ui.button("Cancel").clicked() {
                    self.confirm_action = None;
                }
            });
        }
        match self.state {
            Some(EnrollmentState::Waiting) => {
                ui.spinner();
                ui.label(
                    "Approve the local administrator prompt. Configuration may take a moment.",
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
                    "Operation denied or cancelled. Check service status before retrying."
                } else {
                    "Configuration was denied or cancelled. Enter the key again to retry."
                });
            }
            Some(EnrollmentState::Unverified) => {
                ui.label("Configuration outcome is unverified. Do not repeat the operation until recovery or diagnostics confirms the state.");
            }
            None => {
                ui.label("The protected service stores the key. MCP runs under your account.");
            }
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
    fn only_exact_backend_result_confirms_local_start() {
        assert_eq!(
            result_from("state=local_service_started_remote_unverified\n", Some(0)),
            EnrollmentState::LocalStarted
        );
        assert_eq!(
            result_from("state=local_service_started_remote_unverified\n", Some(1)),
            EnrollmentState::Unverified
        );
        assert_eq!(result_from("", Some(126)), EnrollmentState::Denied);
        assert_eq!(
            result_from("state=requires_inspection\n", Some(2)),
            EnrollmentState::Unverified
        );
    }
}
