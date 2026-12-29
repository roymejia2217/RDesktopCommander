//! Read-only local Windows window picker for the existing egui settings.
//! Selection is a proposal, never a protected SCM grant.
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use windows_sys::Win32::{
    Foundation::{FILETIME, HWND, LPARAM, WAIT_TIMEOUT},
    Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom},
    System::{
        RemoteDesktop::{ProcessIdToSessionId, WTSGetActiveConsoleSessionId},
        Threading::{
            GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
            WaitForSingleObject,
        },
    },
    UI::WindowsAndMessaging::{
        EnumWindows, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId, IsWindow,
        IsWindowVisible,
    },
};

const MAX_WINDOWS: usize = 64;
const MAX_TITLE: usize = 180;
const SESSION_SECONDS: u32 = 120;

#[derive(Clone, Debug)]
pub struct WindowCandidate {
    pub title: String,
    pub session_id: u32,
    pub process_id: u32,
    pub hwnd: u64,
    pub process_created: i64,
}

impl WindowCandidate {
    fn fresh(&self) -> bool {
        capture(self.hwnd as usize as HWND, self.session_id).is_some_and(|new| {
            new.process_id == self.process_id && new.process_created == self.process_created
        })
    }

    /// A one-shot, nonsecret identifier correlates UI selection and native
    /// host readiness. The native service independently verifies owner and WTS.
    pub fn proposal_arguments(&self) -> Option<String> {
        if !self.fresh() {
            return None;
        }
        let mut nonce = [0u8; 16];
        if unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                nonce.as_mut_ptr(),
                nonce.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        } != 0
            || nonce == [0; 16]
        {
            return None;
        }
        let channel = nonce
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        // Decimal values and generated lower-hex only. Window title is never
        // included in the elevated command line or native log.
        Some(format!(
            "--installer-begin-session {} {} {} {} {} {}",
            self.session_id,
            self.process_id,
            self.hwnd,
            self.process_created,
            SESSION_SECONDS,
            channel
        ))
    }
}

fn capture(hwnd: HWND, expected_session: u32) -> Option<WindowCandidate> {
    if hwnd.is_null() || unsafe { IsWindow(hwnd) } == 0 || unsafe { IsWindowVisible(hwnd) } == 0 {
        return None;
    }
    let mut pid = 0u32;
    if unsafe { GetWindowThreadProcessId(hwnd, &mut pid) } == 0
        || pid == 0
        || pid == std::process::id()
    {
        return None;
    }
    let mut session = 0u32;
    if unsafe { ProcessIdToSessionId(pid, &mut session) } == 0 || session != expected_session {
        return None;
    }
    let length = unsafe { GetWindowTextLengthW(hwnd) };
    if length < 1 || length as usize > MAX_TITLE {
        return None;
    }
    let mut chars = [0u16; MAX_TITLE + 1];
    let read = unsafe { GetWindowTextW(hwnd, chars.as_mut_ptr(), chars.len() as i32) };
    if read <= 0 || read > length || read as usize > MAX_TITLE {
        return None;
    }
    let title = String::from_utf16(&chars[..read as usize]).ok()?;
    if title.chars().any(char::is_control) {
        return None;
    }
    let raw = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    if raw.is_null() {
        return None;
    }
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    let (mut created, mut exited, mut kernel, mut user) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    if unsafe {
        GetProcessTimes(
            process.as_raw_handle(),
            &mut created,
            &mut exited,
            &mut kernel,
            &mut user,
        )
    } == 0
        || unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } != WAIT_TIMEOUT
    {
        return None;
    }
    let ticks = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
    if ticks == 0 || ticks > i64::MAX as u64 {
        return None;
    }
    Some(WindowCandidate {
        title,
        session_id: session,
        process_id: pid,
        hwnd: hwnd as usize as u64,
        process_created: ticks as i64,
    })
}

/// No shell, service access, elevation or secret read. It observes only the
/// current interactive worker session and only on direct user request.
fn is_current_console(console: u32, current: u32) -> bool {
    current > 0 && current != u32::MAX && console == current
}
pub fn list_local_windows() -> Vec<WindowCandidate> {
    let session = unsafe { WTSGetActiveConsoleSessionId() };
    let mut current_session = 0u32;
    if unsafe { ProcessIdToSessionId(std::process::id(), &mut current_session) } == 0
        || !is_current_console(session, current_session)
    {
        return Vec::new();
    }
    let mut windows = Vec::<WindowCandidate>::new();
    unsafe extern "system" fn collect(hwnd: HWND, param: LPARAM) -> i32 {
        let all = unsafe { &mut *(param as *mut Vec<WindowCandidate>) };
        if all.len() >= MAX_WINDOWS {
            return 0;
        }
        let session = unsafe { WTSGetActiveConsoleSessionId() };
        if session > 0
            && session != u32::MAX
            && let Some(candidate) = capture(hwnd, session)
        {
            all.push(candidate);
        }
        1
    }
    // A Win32 user32 callback, not arbitrary code loaded from an application.
    unsafe {
        EnumWindows(
            Some(collect),
            (&mut windows as *mut Vec<WindowCandidate>) as isize,
        );
    }
    windows.sort_by_key(|a| a.title.to_lowercase());
    windows
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_cross_session_window_enumeration_or_session_zero() {
        assert!(!is_current_console(0, 0));
        assert!(!is_current_console(u32::MAX, u32::MAX));
        assert!(!is_current_console(4, 1));
        assert!(is_current_console(4, 4));
    }

    #[test]
    fn absent_window_cannot_generate_a_native_session_request() {
        let invalid = WindowCandidate {
            title: "Unavailable".to_owned(),
            session_id: 0,
            process_id: 0,
            hwnd: 0,
            process_created: 0,
        };
        assert!(invalid.proposal_arguments().is_none());
    }
    #[test]
    fn read_only_window_list_is_bounded() {
        let windows = list_local_windows();
        assert!(windows.len() <= MAX_WINDOWS);
        assert!(windows.iter().all(|entry| !entry.title.is_empty()
            && entry.title.len() <= MAX_TITLE * 4
            && entry.hwnd != 0));
    }
}
