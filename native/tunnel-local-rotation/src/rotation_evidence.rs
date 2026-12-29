//! Read only the fixed, sanitized provider-owned status projection. No root
//! process executes Node or reads the raw provider HTTP response.
use crate::linux::verified_parent;
use crate::RotationDenied;
use rustix::fs::{self as osfs, Mode, OFlags};
use serde_json::Value;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

type Result<T> = std::result::Result<T, RotationDenied>;
const STATUS: &str = "/run/rdc-split-health/status.json";
const MAX_STATUS: u64 = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProviderEvidence {
    Authenticated,
    Rejected,
    Pending,
}

pub(crate) fn unix_ms() -> Result<u64> {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| RotationDenied)?
            .as_millis(),
    )
    .map_err(|_| RotationDenied)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Snapshot {
    kind: String,
    invocation: String,
    #[serde(rename = "observedAt")]
    _observed_at: String,
    observed_at_ms: u64,
    local_health: String,
    control_plane_poll: Value,
    control_plane_poll_at_ms: Value,
    #[serde(rename = "mcpInitializeObserved")]
    _mcp_initialize_observed: Value,
    #[serde(rename = "toolDiscovery")]
    _tool_discovery: String,
    control_plane_problem: String,
}

fn evaluate(raw: &[u8], invocation: &str, not_before: u64, now: u64) -> ProviderEvidence {
    use ProviderEvidence::*;
    let Ok(row) = serde_json::from_slice::<Snapshot>(raw) else {
        return Pending;
    };
    if row.kind != "rdc_split_health_v3" || row.invocation != invocation {
        return Pending;
    }
    let observed = row.observed_at_ms;
    if observed < not_before || observed > now || now - observed > 15_000 {
        return Pending;
    }
    match row.control_plane_problem.as_str() {
        "credential_rejected" | "permission_denied" | "rate_limited" => Rejected,
        "none" => {
            if row.control_plane_poll.as_bool() == Some(true)
                && row.local_health == "ready"
                && row.control_plane_poll_at_ms.as_u64().is_some_and(|poll| {
                    poll >= not_before && poll <= observed && observed - poll <= 300_000
                })
            {
                Authenticated
            } else {
                Pending
            }
        }
        _ => Pending,
    }
}

pub(crate) fn observe(uid: u32, invocation: &str, not_before: u64) -> Result<ProviderEvidence> {
    if uid == 0 {
        return Err(RotationDenied);
    }
    let (parent, name) = verified_parent(Path::new(STATUS), uid)?;
    if parent.metadata().map_err(|_| RotationDenied)?.mode() & 0o777 != 0o755 {
        return Err(RotationDenied);
    }
    let file = File::from(
        osfs::openat(
            &parent,
            name.as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| RotationDenied)?,
    );
    let meta = file.metadata().map_err(|_| RotationDenied)?;
    if !meta.is_file()
        || meta.uid() != uid
        || meta.nlink() != 1
        || meta.mode() & 0o777 != 0o644
        || meta.len() == 0
        || meta.len() > MAX_STATUS
    {
        return Err(RotationDenied);
    }
    let mut bytes = Vec::new();
    file.take(MAX_STATUS + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| RotationDenied)?;
    if bytes.len() as u64 != meta.len() {
        return Err(RotationDenied);
    }
    Ok(evaluate(&bytes, invocation, not_before, unix_ms()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    const ID: &str = "1234567890abcdef1234567890abcdef";
    fn fixture() -> Value {
        json!({
            "kind": "rdc_split_health_v3", "observedAt": "fixture", "observedAtMs": 11000,
            "invocation": ID, "localHealth": "ready", "controlPlanePoll": true,
            "controlPlanePollAtMs": 10500, "mcpInitializeObserved": null,
            "toolDiscovery": "unverified", "controlPlaneProblem": "none"
        })
    }
    fn result(value: &Value) -> ProviderEvidence {
        evaluate(&serde_json::to_vec(value).unwrap(), ID, 10000, 12000)
    }
    #[test]
    fn requires_new_invocation_and_post_start_poll() {
        assert_eq!(result(&fixture()), ProviderEvidence::Authenticated);
        for (key, invalid) in [
            ("invocation", json!("other")),
            ("controlPlanePollAtMs", json!(9999)),
            ("controlPlanePollAtMs", json!(11001)),
            ("controlPlanePollAtMs", json!(null)),
            ("observedAtMs", json!(12001)),
            ("observedAtMs", json!(9999)),
            ("controlPlanePoll", json!(false)),
            ("localHealth", json!("not_ready")),
            ("kind", json!("rdc_split_health_v2")),
        ] {
            let mut row = fixture();
            row[key] = invalid;
            assert_eq!(result(&row), ProviderEvidence::Pending, "{key}");
        }
        assert_eq!(
            evaluate(&serde_json::to_vec(&fixture()).unwrap(), ID, 10000, 27000),
            ProviderEvidence::Pending
        );
    }
    #[test]
    fn rejects_duplicate_or_missing_fields() {
        let encoded = serde_json::to_string(&fixture()).unwrap();
        let conflicting = format!(
            "{},\"controlPlaneProblem\":\"none\"}}",
            &encoded[..encoded.len() - 1]
        );
        assert_eq!(
            evaluate(conflicting.as_bytes(), ID, 10000, 12000),
            ProviderEvidence::Pending
        );
        let mut missing = fixture();
        missing.as_object_mut().unwrap().remove("observedAt");
        assert_eq!(result(&missing), ProviderEvidence::Pending);
    }

    #[test]
    fn explicit_provider_errors_override_prior_success() {
        for problem in ["credential_rejected", "permission_denied", "rate_limited"] {
            let mut row = fixture();
            row["controlPlaneProblem"] = json!(problem);
            assert_eq!(result(&row), ProviderEvidence::Rejected);
            row["invocation"] = json!("old");
            assert_eq!(result(&row), ProviderEvidence::Pending);
        }
        let mut row = fixture();
        row["controlPlaneProblem"] = json!("server_error");
        assert_eq!(result(&row), ProviderEvidence::Pending);
    }
}
