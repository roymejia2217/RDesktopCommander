// A Windows GUI product must not show a companion console window.
// Interactive desktop acceptance uses the real registered user session.
#![cfg_attr(windows, windows_subsystem = "windows")]

mod appearance;
#[cfg(target_os = "linux")]
mod linux_setup;

use appearance::Appearance;
use eframe::egui;
use jdc_tunnel_operator_ui::backend::{BackendError, read_installed_overview};
use jdc_tunnel_operator_ui::computer_use::{
    ComputerUseState, ManagementAction, ManagementError, ManagementOutcome, WindowCandidate,
    list_local_windows, manage_installed_selected, observe_installed,
};
use jdc_tunnel_operator_ui::{
    InstalledLayout, Overview, StartupMode, installed_layout, native_wgpu_backends,
    observation_is_stale, startup_mode,
};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};
use time::OffsetDateTime;

#[derive(Clone, Copy, Eq, PartialEq)]
enum Screen {
    Overview,
    ConnectionSetup,
    ComputerUse,
    Diagnose,
    Appearance,
}

#[derive(Clone, Copy)]
enum ComputerPresentation {
    Loading,
    Observed(ComputerUseState),
    Failed(ManagementError),
}
/// Revocation is not a duplicate grant. Keep STOP usable during admission
/// and after an uncertain session result, but never allow another Begin.
fn emergency_stop_eligible(
    active: Option<ManagementAction>,
    unknown: bool,
    observed: ComputerUseState,
) -> bool {
    observed == ComputerUseState::ServiceRunning
        && (active == Some(ManagementAction::Begin) || unknown)
}
/// Allow read-only status reconciliation even when a native operation was
/// inconclusive. Never replay Begin or grant authority through this query.
fn session_state_recheck_eligible(
    active: Option<ManagementAction>,
    unknown: bool,
    observing: bool,
) -> bool {
    !observing && (active == Some(ManagementAction::Begin) || unknown)
}
enum Presentation {
    Loading,
    Snapshot {
        value: Box<Overview>,
        received: Instant,
    },
    Failed(BackendError),
    NoInstallation,
}

// Background connection checks must not erase the last local observation
// or make an unconfigured first-run form look indefinitely busy.
fn replace_with_loading(screen: Screen, presentation: &Presentation) -> bool {
    !matches!(
        screen,
        Screen::ConnectionSetup | Screen::Overview | Screen::Diagnose
    ) || !matches!(presentation, Presentation::Snapshot { .. })
}

// Local readiness is a separate fact from observing a remote response.
fn local_connection_ready(value: &Overview) -> bool {
    value.platform == "linux"
        && value.local_health == "ready"
        && value.control_plane == "none"
        && value.verdict.state != "degraded"
        && matches!(
            value.reason(),
            "MCP_HANDSHAKE_UNOBSERVED"
                | "MCP_TOOLS_LIST_UNVERIFIED"
                | "REMOTE_ROUND_TRIP_UNVERIFIED"
        )
}

fn connection_guidance(value: &Overview, configured: bool) -> &'static str {
    if local_connection_ready(value) {
        "Local tunnel connected. Send a request to your ChatGPT connector to test remote access."
    } else if value.platform == "linux"
        && matches!(value.reason(), "SERVICE_INACTIVE" | "SERVICE_NOT_ENABLED")
    {
        if configured && value.reason() == "SERVICE_INACTIVE" {
            "The configured tunnel is stopped. Select Start to reconnect without replacing credentials."
        } else if configured {
            "Automatic startup is disabled. Select Start to reconnect without replacing credentials."
        } else {
            "Tunnel not connected. Enter your tunnel ID and runtime API key, then select Connect."
        }
    } else if value.platform == "linux" && value.reason() == "CONTROL_PLANE_UNVERIFIED" {
        "Waiting for confirmation from OpenAI. Credentials are not known to be invalid."
    } else {
        guidance(value.reason())
    }
}

// Show the age of the producer's observation, never the age of GUI receipt.
// A timestamp ahead of the local clock is not an observation with age zero.
fn observation_age_label(value: &Overview, now: OffsetDateTime) -> String {
    let Ok(observed) = OffsetDateTime::parse(
        &value.observed_at,
        &time::format_description::well_known::Rfc3339,
    ) else {
        return "Observation age: unavailable".to_owned();
    };
    if observed > now {
        return "Observation age: unavailable (future timestamp)".to_owned();
    }
    format!("Observation age: {}s", (now - observed).whole_seconds())
}

// Status always reflects the current freshness of a read-only observation.
// A stale last-known result cannot be presented as a live tunnel verdict.
fn snapshot_stale(value: &Overview, received_age: Duration, now: OffsetDateTime) -> bool {
    received_age > Duration::from_secs(30) || observation_is_stale(&value.observed_at, now)
}

#[cfg(target_os = "linux")]
fn local_refresh_due(screen: Screen, pending: bool, elapsed: Option<Duration>) -> bool {
    !pending
        && matches!(
            screen,
            Screen::ConnectionSetup | Screen::Overview | Screen::Diagnose
        )
        && elapsed.is_none_or(|age| age >= Duration::from_secs(5))
}

fn snapshot_status_label(
    value: &Overview,
    received_age: Duration,
    now: OffsetDateTime,
) -> &'static str {
    if snapshot_stale(value, received_age, now) {
        "STALE DATA"
    } else if local_connection_ready(value) {
        "LOCAL CONNECTED"
    } else if value.verdict.state == "degraded" {
        "DEGRADED"
    } else {
        "UNVERIFIED"
    }
}

struct OperatorApp {
    appearance: Appearance,
    layout: Option<InstalledLayout>,
    screen: Screen,
    presentation: Presentation,
    receiver: Option<Receiver<Result<Overview, BackendError>>>,
    #[cfg(target_os = "linux")]
    last_refresh: Option<Instant>,
    computer_presentation: ComputerPresentation,
    computer_observation: Option<Receiver<Result<ComputerUseState, ManagementError>>>,
    computer_operation: Option<Receiver<Result<ManagementOutcome, ManagementError>>>,
    computer_active_action: Option<ManagementAction>,
    computer_emergency_stop: Option<Receiver<Result<ManagementOutcome, ManagementError>>>,
    computer_result: Option<Result<ManagementOutcome, ManagementError>>,
    computer_outcome_unknown: bool,
    computer_confirm: Option<ManagementAction>,
    available_windows: Vec<WindowCandidate>,
    chosen_window: Option<usize>,
    tunnel_id: String,
    #[cfg(target_os = "linux")]
    linux_setup: linux_setup::LinuxSetup,
}

impl OperatorApp {
    fn new(ctx: &egui::Context) -> Self {
        // Build accessibility semantics before the first Windows UIA request.
        #[cfg(windows)]
        ctx.enable_accesskit();
        let appearance = Appearance::new(ctx);
        let layout = std::env::current_exe()
            .ok()
            .and_then(|path| installed_layout(&path).ok());
        let mut app = Self {
            appearance,
            layout,
            screen: Screen::Overview,
            presentation: Presentation::NoInstallation,
            receiver: None,
            #[cfg(target_os = "linux")]
            last_refresh: None,
            computer_presentation: ComputerPresentation::Failed(ManagementError::Unavailable),
            computer_observation: None,
            computer_operation: None,
            computer_active_action: None,
            computer_emergency_stop: None,
            computer_result: None,
            computer_outcome_unknown: false,
            computer_confirm: None,
            available_windows: Vec::new(),
            chosen_window: None,
            tunnel_id: String::new(),
            #[cfg(target_os = "linux")]
            linux_setup: linux_setup::LinuxSetup::default(),
        };
        #[cfg(target_os = "linux")]
        if linux_setup::available(app.layout.as_ref()) && !linux_setup::configured() {
            app.screen = Screen::ConnectionSetup;
        }
        app.refresh(ctx);
        app
    }

    fn refresh(&mut self, ctx: &egui::Context) {
        let Some(layout) = self.layout.clone() else {
            self.presentation = Presentation::NoInstallation;
            return;
        };
        if self.receiver.is_some() {
            return;
        }
        #[cfg(target_os = "linux")]
        {
            self.last_refresh = Some(Instant::now());
        }
        if replace_with_loading(self.screen, &self.presentation) {
            self.presentation = Presentation::Loading;
        }
        let (sender, receiver) = mpsc::sync_channel(1);
        let context = ctx.clone();
        std::thread::spawn(move || {
            let result = read_installed_overview(&layout);
            let _ = sender.send(result);
            context.request_repaint();
        });
        self.receiver = Some(receiver);
    }

    fn collect(&mut self) {
        let Some(receiver) = self.receiver.as_ref() else {
            return;
        };
        match receiver.try_recv() {
            Ok(Ok(value)) => {
                self.presentation = Presentation::Snapshot {
                    value: Box::new(value),
                    received: Instant::now(),
                };
                self.receiver = None;
            }
            Ok(Err(reason)) => {
                self.presentation = Presentation::Failed(reason);
                self.receiver = None;
            }
            Err(TryRecvError::Disconnected) => {
                self.presentation = Presentation::Failed(BackendError::Failed);
                self.receiver = None;
            }
            Err(TryRecvError::Empty) => {}
        }
    }
    fn refresh_computer(&mut self, ctx: &egui::Context) {
        if self.computer_observation.is_some()
            || self.computer_emergency_stop.is_some()
            || (self.computer_operation.is_some()
                && self.computer_active_action != Some(ManagementAction::Begin))
        {
            return;
        }
        self.computer_presentation = ComputerPresentation::Loading;
        self.available_windows = list_local_windows();
        self.chosen_window = None;
        let (sender, receiver) = mpsc::sync_channel(1);
        let context = ctx.clone();
        std::thread::spawn(move || {
            let result = std::env::current_exe()
                .map_err(|_| ManagementError::Unavailable)
                .and_then(|exe| observe_installed(&exe));
            let _ = sender.send(result);
            context.request_repaint();
        });
        self.computer_observation = Some(receiver);
    }

    fn collect_computer(&mut self, ctx: &egui::Context) {
        if let Some(receiver) = self.computer_observation.as_ref() {
            match receiver.try_recv() {
                Ok(Ok(value)) => {
                    self.computer_presentation = ComputerPresentation::Observed(value);
                    self.computer_observation = None;
                }
                Ok(Err(reason)) => {
                    self.computer_presentation = ComputerPresentation::Failed(reason);
                    self.computer_observation = None;
                }
                Err(TryRecvError::Disconnected) => {
                    self.computer_presentation =
                        ComputerPresentation::Failed(ManagementError::Unavailable);
                    self.computer_observation = None;
                }
                Err(TryRecvError::Empty) => {}
            }
        }
        if let Some(receiver) = self.computer_operation.as_ref() {
            match receiver.try_recv() {
                Ok(result) => {
                    if matches!(result, Ok(ManagementOutcome::Unverified))
                        || matches!(
                            result,
                            Err(ManagementError::Unavailable | ManagementError::Denied)
                        )
                    {
                        // An unknown native outcome is never retried from this UI.
                        self.computer_outcome_unknown = true;
                    }
                    let refresh = matches!(result, Ok(ManagementOutcome::Completed));
                    self.computer_result = Some(result);
                    self.computer_operation = None;
                    self.computer_active_action = None;
                    if refresh {
                        self.refresh_computer(ctx);
                    }
                }
                Err(TryRecvError::Disconnected) => {
                    self.computer_result = Some(Ok(ManagementOutcome::Unverified));
                    self.computer_outcome_unknown = true;
                    self.computer_operation = None;
                    self.computer_active_action = None;
                }
                Err(TryRecvError::Empty) => {}
            }
        }
        if let Some(receiver) = self.computer_emergency_stop.as_ref() {
            match receiver.try_recv() {
                Ok(result) => {
                    self.computer_emergency_stop = None;
                    let stopped = matches!(result, Ok(ManagementOutcome::Completed));
                    if matches!(result, Ok(ManagementOutcome::Unverified)) || result.is_err() {
                        self.computer_outcome_unknown = true;
                    }
                    self.computer_result = Some(result);
                    if stopped && self.computer_operation.is_none() {
                        self.refresh_computer(ctx);
                    }
                }
                Err(TryRecvError::Disconnected) => {
                    self.computer_emergency_stop = None;
                    self.computer_outcome_unknown = true;
                    self.computer_result = Some(Ok(ManagementOutcome::Unverified));
                }
                Err(TryRecvError::Empty) => {}
            }
        }
    }

    fn begin_computer_operation(&mut self, action: ManagementAction, ctx: &egui::Context) {
        let observed = match self.computer_presentation {
            ComputerPresentation::Observed(state) => state,
            _ => ComputerUseState::Unverified,
        };
        if action == ManagementAction::Stop
            && emergency_stop_eligible(
                self.computer_active_action,
                self.computer_outcome_unknown,
                observed,
            )
        {
            self.computer_confirm = None;
            if self.computer_emergency_stop.is_some() {
                return;
            }
            let context = ctx.clone();
            let (sender, receiver) = mpsc::sync_channel(1);
            std::thread::spawn(move || {
                let result = std::env::current_exe()
                    .map_err(|_| ManagementError::Unavailable)
                    .and_then(|exe| manage_installed_selected(&exe, ManagementAction::Stop, None));
                let _ = sender.send(result);
                context.request_repaint();
            });
            self.computer_emergency_stop = Some(receiver);
            return;
        }
        if self.computer_operation.is_some()
            || self.computer_emergency_stop.is_some()
            || self.computer_outcome_unknown
        {
            return;
        }
        let selected = if action == ManagementAction::Begin {
            let Some(window) = self
                .chosen_window
                .and_then(|id| self.available_windows.get(id))
                .cloned()
            else {
                self.computer_result = Some(Err(ManagementError::Denied));
                self.computer_confirm = None;
                return;
            };
            Some(window)
        } else {
            None
        };
        self.computer_result = None;
        self.computer_confirm = None;
        let context = ctx.clone();
        let (sender, receiver) = mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let result = std::env::current_exe()
                .map_err(|_| ManagementError::Unavailable)
                .and_then(|exe| manage_installed_selected(&exe, action, selected.as_ref()));
            let _ = sender.send(result);
            context.request_repaint();
        });
        self.computer_operation = Some(receiver);
        self.computer_active_action = Some(action);
    }

    fn show_computer(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.heading("Computer Use");
        ui.label(
            "Control one approved window at a time. Windows asks for consent for every session.",
        );
        ui.add_space(12.0);
        match self.computer_presentation {
            ComputerPresentation::Loading => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Checking local setup...");
                });
            }
            ComputerPresentation::Observed(state) => {
                ui.horizontal(|ui| {
                    ui.strong("Local setup:");
                    ui.label(state.label());
                });
                ui.label(state.explanation());
                ui.add_space(14.0);
                if self.computer_operation.is_none() && !self.computer_outcome_unknown {
                    if state.permits(ManagementAction::Prepare)
                        && ui.button("Prepare Computer Use").clicked()
                    {
                        self.computer_confirm = Some(ManagementAction::Prepare);
                    }
                    if state.permits(ManagementAction::Begin) {
                        ui.add_space(12.0);
                        ui.label("Window to control");
                        if ui.button("Find windows").clicked() {
                            self.available_windows = list_local_windows();
                            self.chosen_window = None;
                        }
                        if self.available_windows.is_empty() {
                            ui.weak("No eligible windows found in this session.");
                        } else {
                            egui::ComboBox::from_id_salt("rdc_computer_window")
                                .selected_text(
                                    self.chosen_window
                                        .and_then(|id| self.available_windows.get(id))
                                        .map_or("Select a window", |candidate| {
                                            candidate.title.as_str()
                                        }),
                                )
                                .show_ui(ui, |ui| {
                                    for (index, candidate) in
                                        self.available_windows.iter().enumerate()
                                    {
                                        ui.selectable_value(
                                            &mut self.chosen_window,
                                            Some(index),
                                            &candidate.title,
                                        );
                                    }
                                });
                            if ui
                                .add_enabled(
                                    self.chosen_window.is_some(),
                                    egui::Button::new("Start approved session"),
                                )
                                .clicked()
                            {
                                self.computer_confirm = Some(ManagementAction::Begin);
                            }
                        }
                    }
                    if state.permits(ManagementAction::Stop) && ui.button("Stop session").clicked()
                    {
                        self.computer_confirm = Some(ManagementAction::Stop);
                    }
                    if state.permits(ManagementAction::Retire)
                        && ui.button("Remove Computer Use").clicked()
                    {
                        self.computer_confirm = Some(ManagementAction::Retire);
                    }
                }
            }
            ComputerPresentation::Failed(ManagementError::NotManagedInstallation) => {
                ui.label("Computer Use needs the managed Windows installation.");
                ui.weak("The standard tunnel installation cannot grant desktop access.");
            }
            ComputerPresentation::Failed(_) => {
                ui.label("Local setup could not be verified.");
                ui.weak("No changes were made.");
            }
        }

        let observed = match self.computer_presentation {
            ComputerPresentation::Observed(value) => value,
            _ => ComputerUseState::Unverified,
        };
        let can_recheck = session_state_recheck_eligible(
            self.computer_active_action,
            self.computer_outcome_unknown,
            self.computer_observation.is_some(),
        );
        if can_recheck && ui.button("Check session state").clicked() {
            self.refresh_computer(ctx);
        }
        if emergency_stop_eligible(
            self.computer_active_action,
            self.computer_outcome_unknown,
            observed,
        ) && self.computer_emergency_stop.is_none()
            && ui.button("Stop session").clicked()
        {
            self.computer_confirm = Some(ManagementAction::Stop);
        }
        if self.computer_emergency_stop.is_some() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Stopping the approved session...");
            });
        }
        if self.computer_operation.is_some() && self.computer_emergency_stop.is_none() {
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Waiting for Windows approval and local setup...");
            });
        }
        if let Some(result) = self.computer_result {
            ui.add_space(10.0);
            let message = match result {
                Ok(ManagementOutcome::Completed) => "Windows completed the local change.",
                Ok(ManagementOutcome::Cancelled) => "Windows approval was cancelled.",
                Ok(ManagementOutcome::Unverified) | Err(ManagementError::Unavailable) => {
                    "Windows did not confirm the result. Do not repeat the request."
                }
                Err(ManagementError::Denied) => {
                    "The local change failed. Do not repeat it until setup is verified."
                }
                Err(
                    ManagementError::NotManagedInstallation
                    | ManagementError::UntrustedInstallation,
                ) => "Installed files could not be verified. No changes were made.",
            };
            ui.label(message);
        }
        ui.add_space(18.0);
        ui.separator();

        if let Some(action) = self.computer_confirm {
            let mut accept = false;
            let mut cancel = false;
            let modal = egui::Modal::new(egui::Id::unique("computer_use_confirm"))
                .show(ctx, |ui| {
                    ui.set_min_width(380.0);
                    ui.set_max_width(440.0);
                    ui.heading("Confirm local change");
                    ui.add_space(8.0);
                    let copy = match action {
                        ManagementAction::Prepare =>
                            "Prepare protected services on this computer? Windows will ask for administrator approval. This does not authorize desktop control.",
                        ManagementAction::Begin =>
                            "Start control of the selected window? Windows will request administrator approval, then the Windows desktop user must approve the session.",
                        ManagementAction::Stop =>
                            "Stop the protected session and revoke desktop access now? Windows will request administrator approval.",
                        ManagementAction::Retire =>
                            "Remove local Computer Use access? Windows will stop and remove only resources owned by RDC.",
                    };
                    ui.label(copy);
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        if ui.button("Cancel").clicked() {
                            cancel = true;
                        }
                        let button = match action {
                            ManagementAction::Prepare => "Prepare services",
                            ManagementAction::Begin => "Request session",
                            ManagementAction::Stop => "Stop session",
                            ManagementAction::Retire => "Remove access",
                        };
                        if ui.button(button).clicked() {
                            accept = true;
                        }
                    });
                });
            if modal.should_close() {
                cancel = true;
            }
            if accept {
                self.begin_computer_operation(action, ctx);
            } else if cancel {
                self.computer_confirm = None;
            }
        }
    }

    fn show_navigation(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.heading("Settings");
        ui.add_space(12.0);
        let mut open_computer = false;
        ui.horizontal_wrapped(|ui| {
            if ui
                .selectable_label(self.screen == Screen::Overview, "Tunnel")
                .clicked()
            {
                self.screen = Screen::Overview;
            }
            if ui
                .selectable_label(self.screen == Screen::ConnectionSetup, "Connection setup")
                .clicked()
            {
                self.screen = Screen::ConnectionSetup;
            }
            if cfg!(windows)
                && ui
                    .selectable_label(self.screen == Screen::ComputerUse, "Computer Use")
                    .clicked()
                && self.screen != Screen::ComputerUse
            {
                self.screen = Screen::ComputerUse;
                open_computer = true;
            }
            if ui
                .selectable_label(self.screen == Screen::Diagnose, "Diagnostics")
                .clicked()
            {
                self.screen = Screen::Diagnose;
            }
            if ui
                .selectable_label(self.screen == Screen::Appearance, "Appearance")
                .clicked()
            {
                self.screen = Screen::Appearance;
            }
            ui.separator();
            let busy = self.receiver.is_some()
                || self.computer_observation.is_some()
                || self.computer_operation.is_some()
                || self.computer_emergency_stop.is_some();
            if ui
                .add_enabled(
                    !busy && self.screen != Screen::Appearance,
                    egui::Button::new("Refresh"),
                )
                .clicked()
            {
                if self.screen == Screen::ComputerUse {
                    self.refresh_computer(ctx);
                } else {
                    self.refresh(ctx);
                }
            }
        });
        if open_computer {
            self.refresh_computer(ctx);
        }
        ui.add_space(8.0);
        ui.separator();
    }

    fn connection_configured(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            linux_setup::configured()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    fn show_connection_setup(&mut self, ui: &mut egui::Ui) {
        let configured = self.connection_configured();
        ui.heading(if configured {
            "Connection settings"
        } else {
            "Connect to ChatGPT"
        });
        ui.add_space(8.0);

        if !configured {
            for (label, url, detail) in CONNECTION_SETUP_LINKS.iter().take(2) {
                ui.hyperlink_to(*label, *url);
                ui.label(*detail);
            }
            ui.add_space(8.0);
            let label = ui.label("Tunnel ID");
            let field_width = ui.available_width().min(440.0);
            ui.scope(|ui| {
                appearance::credential_field_style(ui);
                ui.add(
                    egui::TextEdit::singleline(&mut self.tunnel_id)
                        .desired_width(field_width)
                        .char_limit(128)
                        .hint_text("tunnel_…"),
                )
            })
            .inner
            .labelled_by(label.id);
            if !self.tunnel_id.is_empty() && !valid_tunnel_id(&self.tunnel_id) {
                ui.colored_label(
                    ui.visuals().error_fg_color,
                    "Enter a tunnel ID beginning with tunnel_.",
                );
            }
        }
        #[cfg(target_os = "linux")]
        self.linux_setup
            .show(ui, self.layout.as_ref(), &self.tunnel_id);
        #[cfg(not(target_os = "linux"))]
        ui.label("This build does not support protected credential entry on this platform.");
        if !configured {
            ui.label("Never share your API key in ChatGPT, support messages, or a command line.");
        }
        ui.add_space(16.0);
        ui.separator();
        ui.label("ChatGPT connector");
        let (label, url, detail) = CONNECTION_SETUP_LINKS[2];
        ui.hyperlink_to(label, url);
        ui.label(detail);
        if configured {
            ui.collapsing("Manage OpenAI credentials", |ui| {
                for (label, url, detail) in CONNECTION_SETUP_LINKS.iter().take(2) {
                    ui.hyperlink_to(*label, *url);
                    ui.label(*detail);
                }
            });
        }
        ui.add_space(8.0);
        match &self.presentation {
            Presentation::Snapshot { value, received } => {
                ui.ctx().request_repaint_after(Duration::from_secs(1));
                if snapshot_stale(value, received.elapsed(), OffsetDateTime::now_utc()) {
                    ui.label("Local evidence is stale. Refresh to check again.");
                } else {
                    ui.label(connection_guidance(value, self.connection_configured()));
                }
            }
            Presentation::Loading => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Checking local setup. You can enter your credentials now.");
                });
            }
            Presentation::NoInstallation => {
                ui.label("Installation layout not found.");
            }
            Presentation::Failed(reason) => {
                ui.label(reason.display());
            }
        }
        ui.weak("Remote access is confirmed by a successful request in ChatGPT, not by local health checks.");
    }

    fn show_snapshot(&self, ui: &mut egui::Ui, value: &Overview, received: Instant) {
        // Repaint only the local age/staleness presentation, never the child
        // backend. A network/diagnostic refresh still requires user action.
        ui.ctx().request_repaint_after(Duration::from_secs(1));
        let age = received.elapsed();
        let now = OffsetDateTime::now_utc();
        snapshot_view(
            ui,
            self.screen,
            value,
            age,
            now,
            self.connection_configured(),
        );
    }
}

fn snapshot_view(
    ui: &mut egui::Ui,
    screen: Screen,
    value: &Overview,
    age: Duration,
    now: OffsetDateTime,
    configured: bool,
) {
    let status_label = snapshot_status_label(value, age, now);
    let stale = status_label == "STALE DATA";
    let verdict_color = if stale || value.verdict.state == "degraded" {
        ui.visuals().warn_fg_color
    } else {
        ui.visuals().text_color()
    };
    ui.heading(if screen == Screen::Diagnose {
        "Diagnostics"
    } else {
        "Tunnel"
    });
    ui.add_space(8.0);
    ui.colored_label(
        verdict_color,
        egui::RichText::new(status_title(status_label))
            .size(22.0)
            .strong(),
    );
    if stale {
        ui.label("The local observation has expired. Refresh to check again.");
    } else if status_label == "LOCAL CONNECTED" && screen == Screen::Overview {
        ui.label("The local tunnel is running.");
    } else {
        ui.label(connection_guidance(value, configured));
    }
    ui.add_space(16.0);
    if screen == Screen::Diagnose {
        ui.small(format!("Observed at: {}", value.observed_at));
        ui.small(observation_age_label(value, now));
        ui.add_space(8.0);
        egui::Grid::new("evidence_grid")
            .num_columns(2)
            .spacing([24.0, 8.0])
            .striped(true)
            .show(ui, |ui| {
                evidence_row(ui, value.registration_label(), &value.task_registration);
                evidence_row(ui, "Local health", &value.local_health);
                evidence_row(ui, "MCP handshake", &value.mcp_initialize);
                evidence_row(ui, "MCP tools", &value.tool_discovery);
                evidence_row(ui, "Control plane issue", &value.control_plane);
                evidence_row(ui, "Remote MCP delivery", &value.remote_delivery);
            });
        ui.add_space(16.0);
        ui.monospace(format!("Reason: {}", value.reason()));
        ui.label("Local diagnostics cannot confirm remote access.");
    } else if status_label == "LOCAL CONNECTED" {
        ui.separator();
        ui.strong("Remote access");
        ui.label("Send a request through your ChatGPT connector to confirm remote access.");
        ui.hyperlink_to(
            "Open ChatGPT connector settings",
            CONNECTION_SETUP_LINKS[2].1,
        );
    }
}
// Only fixed official destinations. No URL or credential supplied by a profile,
// backend response or clipboard is interpolated into browser navigation.
const CONNECTION_SETUP_LINKS: [(&str, &str, &str); 3] = [
    (
        "Create or manage your tunnel",
        "https://platform.openai.com/settings/organization/tunnels",
        "Select the OpenAI organization that owns your tunnel.",
    ),
    (
        "Create a runtime API key",
        "https://platform.openai.com/settings/organization/api-keys",
        "Use a runtime key with the required permissions, not an admin API key.",
    ),
    (
        "Open ChatGPT connector settings",
        "https://chatgpt.com/#settings/Connectors",
        "Only configure or test the connector while the tunnel is running.",
    ),
];

fn valid_tunnel_id(value: &str) -> bool {
    value.starts_with("tunnel_")
        && value.len() > "tunnel_".len()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn status_title(code: &str) -> &'static str {
    match code {
        "LOCAL CONNECTED" => "Connected locally",
        "STALE DATA" => "Status expired",
        "DEGRADED" => "Connection needs attention",
        _ => "Connection not verified",
    }
}

fn evidence_row(ui: &mut egui::Ui, label: &str, value: &str) {
    ui.label(label);
    ui.monospace(value);
    ui.end_row();
}

fn guidance(reason: &str) -> &'static str {
    match reason {
        "CONTROL_PLANE_CREDENTIAL_REJECTED" => "HTTP 401: credentials rejected. Expiry is unknown.",
        "CONTROL_PLANE_FORBIDDEN" => "HTTP 403: access denied. Check permissions.",
        "CONTROL_PLANE_RATE_LIMITED" => "HTTP 429: rate limited. Try again later.",
        "CONTROL_PLANE_SERVER_ERROR" => {
            "Control-plane server error observed. Check provider service status."
        }
        "CONTROL_PLANE_HTTP_ERROR" => {
            "Other control-plane HTTP error observed. Review HTTP diagnostics."
        }
        "CONTROL_PLANE_UNVERIFIED" => {
            "Control-plane status not verified. Review connectivity and diagnostics."
        }
        "LOCAL_NOT_READY" => "Local tunnel is not ready. Check local health diagnostics.",
        "LOCAL_READINESS_UNVERIFIED" => {
            "Local readiness not verified. Check local health diagnostics."
        }
        "MCP_TOOLS_LIST_UNVERIFIED" => {
            "MCP tool catalog completeness is not verified. Remote access is unverified."
        }
        "MCP_HANDSHAKE_UNOBSERVED" => "MCP handshake not observed.",
        "TASK_STATUS_UNAVAILABLE" => "Tunnel task unavailable. Check installation.",
        "CLIENT_PROVENANCE_UNVERIFIED" => {
            "Tunnel task observed; client provenance unverified. Client-backed checks unavailable."
        }
        "SERVICE_STATUS_UNAVAILABLE" => {
            "Tunnel service status unavailable. Check the installed tunnel service."
        }
        "SERVICE_INACTIVE" => "Tunnel service is inactive. No remote availability is verified.",
        "SERVICE_NOT_ENABLED" => "Tunnel service is not enabled.",
        "LOCAL_DIAGNOSTICS_UNAVAILABLE" => "Local diagnostics unavailable. Check the client.",
        "LOCAL_EVIDENCE_CONFLICT" => "Local checks conflict. Status is unverified.",
        "REMOTE_ROUND_TRIP_UNVERIFIED" => "Local checks passed. Remote request not verified.",
        _ => "Status is incomplete. Review diagnostics.",
    }
}

fn settings_panel(ui: &egui::Ui) -> egui::CentralPanel {
    egui::CentralPanel::default()
        .frame(egui::Frame::central_panel(ui.style()).inner_margin(egui::Margin::same(20)))
}

fn settings_content(ui: &mut egui::Ui, content: impl FnOnce(&mut egui::Ui)) {
    egui::ScrollArea::vertical()
        .id_salt("settings_content")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.set_max_width(ui.available_width().min(680.0));
            content(ui);
        });
}

impl eframe::App for OperatorApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.collect();
        let context = ui.ctx().clone();
        self.collect_computer(&context);
        #[cfg(target_os = "linux")]
        {
            if self.linux_setup.collect() {
                self.refresh(&context);
            }
            if matches!(
                self.screen,
                Screen::ConnectionSetup | Screen::Overview | Screen::Diagnose
            ) && linux_setup::available(self.layout.as_ref())
            {
                // Only read locally published status, including after transient failures.
                context.request_repaint_after(Duration::from_secs(1));
                if local_refresh_due(
                    self.screen,
                    self.receiver.is_some(),
                    self.last_refresh.map(|last| last.elapsed()),
                ) {
                    self.refresh(&context);
                }
            }
        }
        settings_panel(ui).show(ui, |ui| {
            ui.spacing_mut().item_spacing = egui::vec2(8.0, 8.0);
            ui.spacing_mut().button_padding = egui::vec2(10.0, 5.0);
            let styles = &mut ui.style_mut().text_styles;
            for (role, size) in [
                (egui::TextStyle::Body, 15.0),
                (egui::TextStyle::Button, 15.0),
                (egui::TextStyle::Heading, 20.0),
                (egui::TextStyle::Small, 13.0),
            ] {
                styles.insert(role, egui::FontId::proportional(size));
            }
            self.show_navigation(ui, &context);
            #[cfg(target_os = "linux")]
            if self.screen != Screen::ConnectionSetup {
                self.linux_setup.clear_secret();
            }
            ui.add_space(8.0);
            settings_content(ui, |ui| {
                if self.screen == Screen::Appearance {
                    self.appearance.show(ui);
                } else if self.screen == Screen::ComputerUse {
                    self.show_computer(ui, &context);
                } else if self.screen == Screen::ConnectionSetup {
                    self.show_connection_setup(ui);
                } else {
                    match &self.presentation {
                        Presentation::Loading => {
                            ui.spinner();
                            ui.label("Checking tunnel...");
                        }
                        Presentation::NoInstallation => {
                            ui.label("Installation layout not found.");
                        }
                        Presentation::Failed(reason) => {
                            ui.label(
                                egui::RichText::new("Status unavailable")
                                    .color(ui.visuals().warn_fg_color),
                            );
                            ui.label(reason.display());
                        }
                        Presentation::Snapshot { value, received } => {
                            self.show_snapshot(ui, value, *received)
                        }
                    }
                }
            });
        });
    }
}
fn application_icon() -> egui::IconData {
    eframe::icon_data::from_png_bytes(include_bytes!(
        "../../../branding/exports/png/rdc-app-icon-64.png"
    ))
    .expect("validated embedded RDC application icon")
}

fn main() -> eframe::Result {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match startup_mode(&args) {
        Ok(StartupMode::Graphical) => {}
        Ok(StartupMode::CheckInstallation) => {
            let result = std::env::current_exe()
                .map_err(|_| BackendError::UnsafeLayout)
                .and_then(|exe| installed_layout(&exe).map_err(|_| BackendError::UnsafeLayout))
                .and_then(|layout| read_installed_overview(&layout));
            match result {
                Ok(snapshot) => {
                    // All emitted values are allowlisted by parse_overview().
                    println!(
                        "state={} reason={} remote={}",
                        snapshot.verdict.state,
                        snapshot.reason(),
                        snapshot.remote_delivery
                    );
                    return Ok(());
                }
                Err(error) => {
                    eprintln!("{}", error.display());
                    std::process::exit(1);
                }
            }
        }
        Err(_) => {
            eprintln!("Unsupported operator launch options.");
            std::process::exit(2);
        }
    }
    let mut options = eframe::NativeOptions {
        renderer: eframe::Renderer::Wgpu,
        viewport: egui::ViewportBuilder::default()
            .with_title("RDesktopCommander - Settings")
            .with_inner_size([820.0, 620.0])
            .with_min_inner_size([650.0, 460.0])
            .with_icon(application_icon()),
        ..Default::default()
    };
    if let eframe::egui_wgpu::WgpuSetup::CreateNew(ref mut setup) = options.wgpu_options.wgpu_setup
    {
        setup.instance_descriptor.backends = native_wgpu_backends();
    }
    eframe::run_native(
        "RDesktopCommander Settings",
        options,
        Box::new(|cc| Ok(Box::new(OperatorApp::new(&cc.egui_ctx)))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    #[cfg(windows)]
    #[test]
    fn settings_initial_frame_provides_accesskit_tree() {
        let ctx = egui::Context::default();
        let _app = OperatorApp::new(&ctx);
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            let _ = ui.button("Tunnel");
        });
        let emitted_tree = output.platform_output.accesskit_update.is_some();
        // Headless egui has no renderer to acknowledge font-texture changes.
        output.textures_delta.clear();
        assert!(
            emitted_tree,
            "Windows Settings must generate an AccessKit tree on its first frame"
        );
    }

    #[test]
    fn embedded_application_icon_decodes_to_expected_rgba_dimensions() {
        let icon = application_icon();
        assert_eq!((icon.width, icon.height), (64, 64));
        assert_eq!(icon.rgba.len(), 64 * 64 * 4);
        assert!(icon.rgba.chunks_exact(4).any(|pixel| pixel[3] == 0));
        assert!(icon.rgba.chunks_exact(4).any(|pixel| pixel[3] == 255));
    }

    fn sample() -> Overview {
        jdc_tunnel_operator_ui::parse_overview(
            br#"{"kind":"tunnel_operator_overview_v1","platform":"win32","capabilities":"read_only","observedAt":"2026-11-06T15:00:00Z","taskRegistration":"observed","localHealth":"not_ready","mcpInitialize":"not_observed","toolDiscovery":"unverified","controlPlane":"unverified","remoteDelivery":"not_observed","verdict":{"state":"degraded","reasonCode":"LOCAL_NOT_READY"}}"#,
        )
        .expect("valid read-only fixture")
    }

    #[test]
    fn settings_content_wraps_long_text_at_supported_window_sizes() {
        let message = "Your key is stored by the protected tunnel service; the desktop MCP process runs under your account.";
        for size in [egui::vec2(650.0, 460.0), egui::vec2(820.0, 620.0)] {
            let ctx = egui::Context::default();
            let viewport = egui::Rect::from_min_size(egui::Pos2::ZERO, size);
            let input = egui::RawInput {
                screen_rect: Some(viewport),
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| {
                settings_panel(ui).show(ui, |ui| {
                    settings_content(ui, |ui| {
                        let available = ui.available_rect_before_wrap();
                        let label = ui.label(message);
                        assert!(label.rect.right() <= available.right() + 0.5);
                        assert!(label.rect.right() <= viewport.right() - 19.0);
                    });
                });
            });
            output.textures_delta.clear();
        }
    }

    #[test]
    fn settings_panel_paints_an_opaque_surface_across_the_viewport() {
        for theme in [egui::Theme::Light, egui::Theme::Dark] {
            let context = egui::Context::default();
            context.set_theme(match theme {
                egui::Theme::Light => egui::ThemePreference::Light,
                egui::Theme::Dark => egui::ThemePreference::Dark,
            });
            let viewport = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(650.0, 460.0));
            let input = egui::RawInput {
                screen_rect: Some(viewport),
                ..Default::default()
            };
            let surface = context.style_of(theme).visuals.panel_fill;
            assert_eq!(surface.a(), 255);
            let mut output = context.run_ui(input, |ui| {
                settings_panel(ui).show(ui, |ui| {
                    ui.label("Settings");
                });
            });
            output.textures_delta.clear();
            assert!(
                output.shapes.iter().any(|clipped| {
                    matches!(&clipped.shape, egui::Shape::Rect(rect)
                    if rect.fill == surface && rect.rect.contains_rect(viewport))
                }),
                "the native settings panel must paint its complete theme surface"
            );
        }
    }

    #[test]
    fn native_status_view_exposes_remote_action_only_for_current_local_readiness() {
        use egui_kittest::{Harness, kittest::Queryable as _};
        let mut value = sample();
        value.platform = "linux".into();
        value.local_health = "ready".into();
        value.control_plane = "none".into();
        value.verdict.state = "unverified".into();
        value.verdict.reason_code = "MCP_HANDSHAKE_UNOBSERVED".into();
        let now = OffsetDateTime::parse(
            "2026-11-06T15:00:10Z",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();

        for theme in [egui::Theme::Light, egui::Theme::Dark] {
            for size in [egui::vec2(650.0, 460.0), egui::vec2(820.0, 620.0)] {
                let harness = Harness::builder()
                    .with_size(size)
                    .with_theme(theme)
                    .build_ui(|ui| {
                        snapshot_view(ui, Screen::Overview, &value, Duration::ZERO, now, true);
                    });
                harness.get_by_label("Open ChatGPT connector settings");
                harness.get_by_label("Connected locally");
                assert!(harness.query_by_label("MCP handshake").is_none());

                let stale = Harness::builder()
                    .with_size(size)
                    .with_theme(theme)
                    .build_ui(|ui| {
                        snapshot_view(
                            ui,
                            Screen::Overview,
                            &value,
                            Duration::from_secs(31),
                            now,
                            true,
                        );
                    });
                stale.get_by_label("Status expired");
                assert!(
                    stale
                        .query_by_label("Open ChatGPT connector settings")
                        .is_none()
                );

                let diagnostic = Harness::builder()
                    .with_size(size)
                    .with_theme(theme)
                    .build_ui(|ui| {
                        settings_content(ui, |ui| {
                            snapshot_view(ui, Screen::Diagnose, &value, Duration::ZERO, now, true);
                        });
                    });
                let handshake = diagnostic.get_by_label("MCP handshake");
                assert!(handshake.rect().width() >= 80.0 && handshake.rect().height() <= 30.0);
                assert!(
                    diagnostic
                        .query_by_label("Open ChatGPT connector settings")
                        .is_none()
                );
            }
        }
    }

    #[test]
    fn connection_refresh_preserves_observation_and_first_run_instructions() {
        let mut value = sample();
        value.platform = "linux".into();
        value.verdict.reason_code = "SERVICE_INACTIVE".into();
        assert!(connection_guidance(&value, false).contains("select Connect"));
        assert!(connection_guidance(&value, true).contains("configured tunnel is stopped"));
        assert!(!connection_guidance(&value, true).contains("select Connect"));
        assert!(connection_guidance(&value, true).contains("Start"));
        value.verdict.reason_code = "SERVICE_NOT_ENABLED".into();
        assert!(connection_guidance(&value, true).contains("Automatic startup is disabled"));
        assert!(connection_guidance(&value, true).contains("Start"));
        let snapshot = Presentation::Snapshot {
            value: Box::new(value),
            received: Instant::now(),
        };
        assert!(!replace_with_loading(Screen::ConnectionSetup, &snapshot));
        assert!(!replace_with_loading(Screen::Overview, &snapshot));
        assert!(replace_with_loading(
            Screen::ConnectionSetup,
            &Presentation::NoInstallation
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn local_refresh_recovers_without_overlapping_requests() {
        assert!(local_refresh_due(Screen::ConnectionSetup, false, None));
        assert!(!local_refresh_due(Screen::ConnectionSetup, true, None));
        assert!(!local_refresh_due(
            Screen::Overview,
            false,
            Some(Duration::from_secs(4))
        ));
        assert!(local_refresh_due(
            Screen::Overview,
            false,
            Some(Duration::from_secs(5))
        ));
        assert!(local_refresh_due(
            Screen::Diagnose,
            false,
            Some(Duration::from_secs(5))
        ));
        assert!(!local_refresh_due(Screen::Appearance, false, None));
    }

    #[test]
    fn healthy_linux_status_is_not_a_remote_claim_or_a_failure() {
        let mut value = sample();
        value.platform = "linux".into();
        value.local_health = "ready".into();
        value.control_plane = "none".into();
        value.verdict.state = "unverified".into();
        value.verdict.reason_code = "MCP_HANDSHAKE_UNOBSERVED".into();
        let now = OffsetDateTime::parse(
            "2026-11-06T15:00:10Z",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();
        assert_eq!(
            snapshot_status_label(&value, Duration::ZERO, now),
            "LOCAL CONNECTED"
        );
        assert_eq!(value.remote_delivery, "not_observed");
        assert!(connection_guidance(&value, false).contains("test remote access"));
        assert_eq!(
            snapshot_status_label(&value, Duration::from_secs(31), now),
            "STALE DATA"
        );
        value.control_plane = "unverified".into();
        value.verdict.reason_code = "CONTROL_PLANE_UNVERIFIED".into();
        assert!(!local_connection_ready(&value));
        assert!(connection_guidance(&value, false).contains("Waiting for confirmation"));
        value.verdict.state = "degraded".into();
        value.control_plane = "credential_rejected".into();
        value.verdict.reason_code = "CONTROL_PLANE_CREDENTIAL_REJECTED".into();
        assert_eq!(
            snapshot_status_label(&value, Duration::ZERO, now),
            "DEGRADED"
        );
        assert!(connection_guidance(&value, false).contains("HTTP 401"));
    }

    #[test]
    fn stale_snapshot_is_not_presented_as_current_health() {
        let value = sample();
        let recent = OffsetDateTime::parse(
            "2026-11-06T15:00:10Z",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();
        assert!(!snapshot_stale(&value, Duration::from_secs(10), recent));
        assert!(snapshot_stale(&value, Duration::from_secs(31), recent));
        let old = OffsetDateTime::parse(
            "2026-11-06T15:00:31Z",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();
        assert!(snapshot_stale(&value, Duration::ZERO, old));
        assert_eq!(
            snapshot_status_label(&value, Duration::from_secs(31), recent),
            "STALE DATA"
        );
    }

    #[test]
    fn age_label_uses_source_observation_instead_of_ui_receive_time() {
        let value = sample();
        let old = OffsetDateTime::parse(
            "2026-11-06T15:02:00Z",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();
        // A delayed backend may deliver evidence that is already two minutes old.
        assert_eq!(observation_age_label(&value, old), "Observation age: 120s");
        let future = OffsetDateTime::parse(
            "2026-11-06T14:59:55Z",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();
        assert_eq!(
            observation_age_label(&value, future),
            "Observation age: unavailable (future timestamp)"
        );
    }

    #[test]
    fn tunnel_id_input_rejects_spaces_and_control_characters() {
        assert!(valid_tunnel_id("tunnel_00000000000000000000000000000000"));
        assert!(valid_tunnel_id("tunnel_fixture-id"));
        assert!(!valid_tunnel_id(""));
        assert!(!valid_tunnel_id("tunnel_id\n"));
        assert!(!valid_tunnel_id("tunnel id"));
        assert!(!valid_tunnel_id(&"a".repeat(129)));
    }

    #[test]
    fn connection_setup_links_are_fixed_official_destinations() {
        let destinations = CONNECTION_SETUP_LINKS.map(|(_, url, _)| url);
        assert_eq!(
            destinations,
            [
                "https://platform.openai.com/settings/organization/tunnels",
                "https://platform.openai.com/settings/organization/api-keys",
                "https://chatgpt.com/#settings/Connectors",
            ]
        );
        assert!(CONNECTION_SETUP_LINKS[1].2.contains("not an admin API key"));
        assert!(
            CONNECTION_SETUP_LINKS[2]
                .2
                .contains("while the tunnel is running")
        );
    }

    #[test]
    fn diagnostics_do_not_report_401_without_credential_rejection_evidence() {
        assert!(guidance("SERVICE_INACTIVE").contains("inactive"));
        assert!(!guidance("SERVICE_INACTIVE").contains("401"));
        assert!(guidance("CONTROL_PLANE_CREDENTIAL_REJECTED").contains("401"));
        assert!(guidance("CONTROL_PLANE_FORBIDDEN").contains("403"));
        assert!(guidance("CONTROL_PLANE_RATE_LIMITED").contains("429"));
    }

    #[test]
    fn unverified_tool_catalog_guidance_does_not_assert_incompleteness() {
        let message = guidance("MCP_TOOLS_LIST_UNVERIFIED");
        assert!(message.contains("not verified"), "{message}");
        assert!(!message.contains("are incomplete"), "{message}");
        assert!(message.contains("Remote access is unverified"), "{message}");
    }

    #[test]
    fn observed_control_plane_faults_get_specific_secret_free_guidance() {
        let cases = [
            ("CONTROL_PLANE_SERVER_ERROR", "server error"),
            ("CONTROL_PLANE_HTTP_ERROR", "HTTP error"),
            ("CONTROL_PLANE_UNVERIFIED", "not verified"),
            ("LOCAL_NOT_READY", "not ready"),
            ("LOCAL_READINESS_UNVERIFIED", "not verified"),
        ];
        for (reason, expected) in cases {
            let message = guidance(reason);
            assert!(message.contains(expected), "{reason}: {message}");
            assert!(!message.contains("401"), "{reason}: no false 401");
            assert!(!message.contains("expired"), "{reason}: no inferred expiry");
            assert!(
                !message.contains("rotate"),
                "{reason}: no unauthorized action"
            );
        }
    }

    #[test]
    fn unverified_client_provenance_guides_operator_without_unsafe_action() {
        let message = guidance("CLIENT_PROVENANCE_UNVERIFIED");
        assert!(message.contains("task"));
        assert!(message.contains("client"));
        assert!(message.contains("checks unavailable"));
        assert!(!message.contains("401"));
        assert!(!message.contains("restart"));
        assert!(!message.contains("rotate"));
    }

    #[test]
    fn visible_snapshot_requests_periodic_repaint_without_polling_backend() {
        let app = OperatorApp {
            appearance: Appearance::with_path(&egui::Context::default(), None),
            layout: None,
            screen: Screen::Overview,
            presentation: Presentation::NoInstallation,
            receiver: None,
            #[cfg(target_os = "linux")]
            last_refresh: None,
            computer_presentation: ComputerPresentation::Failed(ManagementError::Unavailable),
            computer_observation: None,
            computer_operation: None,
            computer_active_action: None,
            computer_emergency_stop: None,
            computer_result: None,
            computer_outcome_unknown: false,
            computer_confirm: None,
            available_windows: Vec::new(),
            chosen_window: None,
            tunnel_id: String::new(),
            #[cfg(target_os = "linux")]
            linux_setup: linux_setup::LinuxSetup::default(),
        };
        let ctx = egui::Context::default();
        let requested = Arc::new(Mutex::new(Vec::<Duration>::new()));
        ctx.set_repaint_observer({
            let requested = requested.clone();
            move |info| requested.lock().unwrap().push(info.delay)
        });
        let value = sample();
        let output = ctx.run_ui(Default::default(), |ui| {
            app.show_snapshot(ui, &value, Instant::now());
        });
        output.drop_without_applying_deltas();
        assert!(
            requested.lock().unwrap().iter().any(|delay| {
                *delay >= Duration::from_millis(900) && *delay <= Duration::from_secs(1)
            }),
            "the visible observation must refresh age/staleness each second"
        );
        assert!(app.receiver.is_none(), "repaint must not poll the backend");
    }

    #[test]
    fn read_only_recheck_survives_uncertain_native_result() {
        assert!(session_state_recheck_eligible(None, true, false));
        assert!(session_state_recheck_eligible(
            Some(ManagementAction::Begin),
            false,
            false
        ));
        assert!(!session_state_recheck_eligible(None, false, false));
        assert!(!session_state_recheck_eligible(None, true, true));
        assert!(!session_state_recheck_eligible(
            Some(ManagementAction::Stop),
            false,
            false
        ));
    }
    #[test]
    fn stop_remains_eligible_during_begin_and_unknown_session_state() {
        assert!(!emergency_stop_eligible(
            Some(ManagementAction::Begin),
            false,
            ComputerUseState::Prepared
        ));
        assert!(emergency_stop_eligible(
            Some(ManagementAction::Begin),
            false,
            ComputerUseState::ServiceRunning
        ));
        assert!(emergency_stop_eligible(
            None,
            true,
            ComputerUseState::ServiceRunning
        ));
        assert!(!emergency_stop_eligible(
            Some(ManagementAction::Prepare),
            false,
            ComputerUseState::NotConfigured
        ));
        assert!(!emergency_stop_eligible(
            None,
            true,
            ComputerUseState::Unverified
        ));
    }
    #[test]
    fn unknown_native_outcome_blocks_second_management_attempt() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let mut app = OperatorApp {
            appearance: Appearance::with_path(&egui::Context::default(), None),
            layout: None,
            screen: Screen::ComputerUse,
            presentation: Presentation::NoInstallation,
            receiver: None,
            #[cfg(target_os = "linux")]
            last_refresh: None,
            computer_presentation: ComputerPresentation::Observed(ComputerUseState::Prepared),
            computer_observation: None,
            computer_operation: Some(receiver),
            computer_active_action: Some(ManagementAction::Prepare),
            computer_emergency_stop: None,
            computer_result: None,
            computer_outcome_unknown: false,
            computer_confirm: None,
            available_windows: Vec::new(),
            chosen_window: None,
            tunnel_id: String::new(),
            #[cfg(target_os = "linux")]
            linux_setup: linux_setup::LinuxSetup::default(),
        };
        sender.send(Ok(ManagementOutcome::Unverified)).unwrap();
        let context = egui::Context::default();
        app.collect_computer(&context);
        assert!(app.computer_outcome_unknown);
        assert!(app.computer_operation.is_none());
        app.begin_computer_operation(ManagementAction::Retire, &context);
        assert!(
            app.computer_operation.is_none(),
            "ambiguous native effect must never be replayed"
        );
    }

    #[test]
    fn cancelled_windows_approval_is_not_reported_as_a_native_grant() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let mut app = OperatorApp {
            appearance: Appearance::with_path(&egui::Context::default(), None),
            layout: None,
            screen: Screen::ComputerUse,
            presentation: Presentation::NoInstallation,
            receiver: None,
            #[cfg(target_os = "linux")]
            last_refresh: None,
            computer_presentation: ComputerPresentation::Observed(ComputerUseState::NotConfigured),
            computer_observation: None,
            computer_operation: Some(receiver),
            computer_active_action: Some(ManagementAction::Prepare),
            computer_emergency_stop: None,
            computer_result: None,
            computer_outcome_unknown: false,
            computer_confirm: None,
            available_windows: Vec::new(),
            chosen_window: None,
            tunnel_id: String::new(),
            #[cfg(target_os = "linux")]
            linux_setup: linux_setup::LinuxSetup::default(),
        };
        sender.send(Ok(ManagementOutcome::Cancelled)).unwrap();
        app.collect_computer(&egui::Context::default());
        assert!(matches!(
            app.computer_result,
            Some(Ok(ManagementOutcome::Cancelled))
        ));
        assert!(
            !app.computer_outcome_unknown,
            "a confirmed UAC cancellation has no effect"
        );
    }
}
