//! Local presentation preferences only. Never consumed by the runtime authority.
use eframe::egui;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

const MAX_PREFERENCE_BYTES: u64 = 1024;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ThemeChoice {
    #[default]
    System,
    Light,
    Dark,
}

impl ThemeChoice {
    fn apply(self, ctx: &egui::Context) {
        ctx.set_theme(match self {
            Self::System => egui::ThemePreference::System,
            Self::Light => egui::ThemePreference::Light,
            Self::Dark => egui::ThemePreference::Dark,
        });
    }

    fn label(self) -> &'static str {
        match self {
            Self::System => "System",
            Self::Light => "Light",
            Self::Dark => "Dark",
        }
    }
}

fn absolute_env(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

fn preference_path() -> Option<PathBuf> {
    #[cfg(windows)]
    let root = absolute_env("LOCALAPPDATA");
    #[cfg(target_os = "linux")]
    let root = absolute_env("XDG_CONFIG_HOME")
        .or_else(|| absolute_env("HOME").map(|home| home.join(".config")));
    root.map(|root| root.join("RDesktopCommander").join("appearance-v1.json"))
}

fn read_choice(path: &Path) -> io::Result<ThemeChoice> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(ThemeChoice::System),
        Err(error) => return Err(error),
    };
    let mut bytes = Vec::new();
    file.take(MAX_PREFERENCE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_PREFERENCE_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    serde_json::from_slice(&bytes).map_err(io::Error::other)
}

fn save_choice(path: &Path, choice: ThemeChoice) -> io::Result<()> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    fs::create_dir_all(parent)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    serde_json::to_writer(&mut file, &choice).map_err(io::Error::other)?;
    file.write_all(b"\n")?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|error| error.error)?;
    Ok(())
}

fn reset_choice(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn brand_tokens() -> serde_json::Value {
    serde_json::from_str(include_str!("../../../branding/tokens/rdc.tokens.json"))
        .expect("valid committed RDC design tokens")
}

fn token_color(tokens: &serde_json::Value, theme: &str, role: &str) -> egui::Color32 {
    let alias = tokens["color"][theme][role]["$value"]
        .as_str()
        .and_then(|value| value.strip_prefix("{color.palette."))
        .and_then(|value| value.strip_suffix('}'))
        .expect("valid semantic RDC color alias");
    let hex = tokens["color"]["palette"][alias]["$value"]["hex"]
        .as_str()
        .and_then(|value| value.strip_prefix('#'))
        .expect("valid RDC palette color");
    assert_eq!(hex.len(), 6, "RDC palette must use six-digit RGB");
    let rgb = u32::from_str_radix(hex, 16).expect("valid RDC RGB color");
    egui::Color32::from_rgb((rgb >> 16) as u8, (rgb >> 8) as u8, rgb as u8)
}

fn install_palette(ctx: &egui::Context) {
    let tokens = brand_tokens();
    for (theme, name, mut visuals) in [
        (egui::Theme::Light, "light", egui::Visuals::light()),
        (egui::Theme::Dark, "dark", egui::Visuals::dark()),
    ] {
        visuals.panel_fill = token_color(&tokens, name, "surface");
        visuals.window_fill = visuals.panel_fill;
        visuals.widgets.noninteractive.fg_stroke.color = token_color(&tokens, name, "text");
        visuals.hyperlink_color = token_color(&tokens, name, "accent");
        visuals.selection.bg_fill = visuals.hyperlink_color;
        visuals.selection.stroke.color = visuals.panel_fill;
        visuals.error_fg_color = token_color(&tokens, name, "error");
        visuals.warn_fg_color = visuals.error_fg_color;
        // Retain egui's state-specific widget colors and disabled semantics.
        ctx.set_visuals_of(theme, visuals);
    }
}

/// Distinguishable input boundaries on both governed surfaces. Keep egui's
/// native state-driven border, with an accent focus ring only for text fields.
pub(crate) fn credential_field_style(ui: &mut egui::Ui) {
    let visuals = ui.visuals_mut();
    let accent = visuals.hyperlink_color;
    visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, egui::Color32::from_gray(120));
    visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.0, accent);
    visuals.selection.stroke = egui::Stroke::new(2.0, accent);
}

pub(crate) struct Appearance {
    choice: ThemeChoice,
    path: Option<PathBuf>,
    notice: Option<&'static str>,
}

impl Appearance {
    pub(crate) fn new(ctx: &egui::Context) -> Self {
        Self::with_path(ctx, preference_path())
    }

    pub(crate) fn with_path(ctx: &egui::Context, path: Option<PathBuf>) -> Self {
        install_palette(ctx);
        let (choice, notice) = match path.as_deref().map(read_choice) {
            Some(Ok(choice)) => (choice, None),
            Some(Err(_)) => (
                ThemeChoice::System,
                Some("Appearance could not be loaded. System theme is in use."),
            ),
            None => (
                ThemeChoice::System,
                Some("Appearance storage is unavailable. Changes are session-only."),
            ),
        };
        choice.apply(ctx);
        Self {
            choice,
            path,
            notice,
        }
    }

    pub(crate) fn show(&mut self, ui: &mut egui::Ui) {
        ui.heading("Appearance");
        ui.add_space(8.0);
        let mut next = self.choice;
        // Real buttons expose a stable UIA InvokePattern for all three
        // choices. A selected selectable_label/radio_value can instead become
        // a MenuItem with only ExpandCollapsePattern on Windows AccessKit.
        // Do not emulate clicks through coordinates or test-only input.
        for choice in [ThemeChoice::System, ThemeChoice::Light, ThemeChoice::Dark] {
            ui.horizontal(|ui| {
                let label = if choice == ThemeChoice::System {
                    "Use system theme"
                } else {
                    choice.label()
                };
                if ui.button(label).clicked() {
                    next = choice;
                }
            });
        }
        if next != self.choice {
            self.choice = next;
            self.choice.apply(ui.ctx());
            self.notice = match self.path.as_deref().map(|path| save_choice(path, next)) {
                Some(Ok(())) => None,
                _ => Some("Appearance could not be saved. Changes are session-only."),
            };
        }
        ui.label(format!("Selected theme: {}", self.choice.label()));
        if let Some(notice) = self.notice {
            ui.colored_label(ui.visuals().warn_fg_color, notice);
        }
        ui.add_space(12.0);
        if ui.button("Reset appearance").clicked() {
            self.choice = ThemeChoice::System;
            self.choice.apply(ui.ctx());
            self.notice = match self.path.as_deref().map(reset_choice) {
                Some(Ok(())) => None,
                _ => Some("Appearance could not be reset on disk."),
            };
        }
        ui.separator();
        ui.label("Closing Settings does not stop the tunnel or revoke access.");
        if ui.button("Close window").clicked() {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_preference_uses_system_without_creating_a_file() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("appearance-v1.json");
        assert_eq!(read_choice(&path).unwrap(), ThemeChoice::System);
        assert!(!path.exists());
    }

    #[test]
    fn each_theme_survives_reopening_and_replacement() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("settings").join("appearance-v1.json");
        for choice in [ThemeChoice::Light, ThemeChoice::Dark, ThemeChoice::System] {
            save_choice(&path, choice).unwrap();
            assert_eq!(read_choice(&path).unwrap(), choice);
        }
        assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
    }

    #[test]
    fn invalid_or_oversized_preference_is_not_accepted_or_rewritten() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("appearance-v1.json");
        for bytes in [b"\"future-theme\"".to_vec(), vec![b' '; 1025]] {
            fs::write(&path, &bytes).unwrap();
            assert!(read_choice(&path).is_err());
            assert_eq!(fs::read(&path).unwrap(), bytes);
        }
    }

    #[test]
    fn failed_save_does_not_replace_an_existing_directory() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("appearance-v1.json");
        fs::create_dir(&path).unwrap();
        assert!(save_choice(&path, ThemeChoice::Light).is_err());
        assert!(path.is_dir());
    }

    #[test]
    fn reset_removes_only_appearance_and_restores_system() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("appearance-v1.json");
        let unrelated = directory.path().join("unrelated");
        fs::write(&unrelated, b"preserve").unwrap();
        save_choice(&path, ThemeChoice::Dark).unwrap();
        reset_choice(&path).unwrap();
        reset_choice(&path).unwrap();
        assert_eq!(read_choice(&path).unwrap(), ThemeChoice::System);
        assert_eq!(fs::read(&unrelated).unwrap(), b"preserve");
    }

    #[test]
    fn appearance_journey_exposes_semantic_controls_and_persists_changes() {
        use egui_kittest::{Harness, kittest::Queryable as _};
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("appearance-v1.json");
        let mut appearance = Appearance {
            choice: ThemeChoice::System,
            path: Some(path.clone()),
            notice: None,
        };
        let mut harness = Harness::builder()
            .with_size(egui::vec2(650.0, 460.0))
            .build_ui(|ui| appearance.show(ui));
        harness.get_by_label("Reset appearance");
        harness.get_by_label("Close window");
        harness.get_by_label("Closing Settings does not stop the tunnel or revoke access.");
        harness.get_by_label("Selected theme: System");
        assert!(!path.exists());
        for (label, selected, expected) in [
            ("Light", "Selected theme: Light", ThemeChoice::Light),
            ("Dark", "Selected theme: Dark", ThemeChoice::Dark),
            (
                "Use system theme",
                "Selected theme: System",
                ThemeChoice::System,
            ),
        ] {
            harness.get_by_label(label).click_accesskit();
            harness.run();
            harness.get_by_label(selected);
            assert_eq!(read_choice(&path).unwrap(), expected);
        }
        harness.get_by_label("Reset appearance").click_accesskit();
        harness.run();
        harness.get_by_label("Selected theme: System");
        assert!(!path.exists());
    }

    #[test]
    fn explicit_theme_selects_the_governed_visuals() {
        let ctx = egui::Context::default();
        install_palette(&ctx);
        for (choice, dark) in [(ThemeChoice::Light, false), (ThemeChoice::Dark, true)] {
            choice.apply(&ctx);
            assert_eq!(ctx.global_style().visuals.dark_mode, dark);
        }
        let tokens = brand_tokens();
        for (theme, name) in [(egui::Theme::Light, "light"), (egui::Theme::Dark, "dark")] {
            let style = ctx.style_of(theme);
            assert_eq!(
                style.visuals.panel_fill,
                token_color(&tokens, name, "surface")
            );
            assert_eq!(
                style.visuals.error_fg_color,
                token_color(&tokens, name, "error")
            );
        }
    }
}
