//! Verifies OS-installed ordinary MCP module custody without requiring an
//! incorrect admin-only protected ACL on the whole Program Files tree.
#[cfg(test)]
#[path="windows_ordinary_acl_tests.rs"]
mod tests;
