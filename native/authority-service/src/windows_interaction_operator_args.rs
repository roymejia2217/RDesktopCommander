//! Shared canonical selection parser; parsing never grants any authority.
use jdc_authority_service::{
    windows_interaction_lifecycle::OperatorWindowSelection, IdentityDenied,
};

fn canonical_number<T: std::str::FromStr + ToString>(s: &str) -> Result<T, IdentityDenied> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(IdentityDenied);
    }
    let value: T = s.parse().map_err(|_| IdentityDenied)?;
    if value.to_string() != s {
        return Err(IdentityDenied);
    }
    Ok(value)
}

pub(super) fn parse_selection(
    args: &[String],
    expected: &str,
) -> Result<OperatorWindowSelection, IdentityDenied> {
    let [command, session, pid, hwnd, created, seconds, channel] = args else {
        return Err(IdentityDenied);
    };
    if command != expected
        || channel.len() != 32
        || !channel
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(IdentityDenied);
    }
    let mut id = [0; 16];
    for (i, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&channel[i * 2..i * 2 + 2], 16).map_err(|_| IdentityDenied)?;
    }
    let selection = OperatorWindowSelection {
        session_id: canonical_number(session)?,
        process_id: canonical_number(pid)?,
        window: canonical_number(hwnd)?,
        process_creation_time: canonical_number(created)?,
        duration_seconds: canonical_number(seconds)?,
        channel: id,
    };
    selection.validate()?;
    Ok(selection)
}
