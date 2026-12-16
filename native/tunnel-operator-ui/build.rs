use std::{env, fs, path::PathBuf, process::Command};

fn main() {
    let icon = "../../branding/exports/windows/rdc-app-icon.ico";
    let script = "resources/app.rc";
    println!("cargo::rerun-if-changed={icon}");
    println!("cargo::rerun-if-changed={script}");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let target = env::var("TARGET").expect("Cargo target");
    assert_eq!(
        env::var("CARGO_CFG_TARGET_ENV").as_deref(),
        Ok("msvc"),
        "Windows settings builds require the supported MSVC toolchain"
    );
    // Reuse the MSVC discovery crate already present in the locked graph.
    // The discovered tool's PATH contains the Windows SDK tools.
    let linker = find_msvc_tools::find(&target, "link.exe").expect("MSVC toolchain unavailable");
    let search = linker
        .get_envs()
        .find(|(key, _)| key.eq_ignore_ascii_case("PATH"))
        .and_then(|(_, value)| value.map(std::ffi::OsStr::to_os_string))
        .or_else(|| env::var_os("PATH"))
        .expect("Windows SDK tool path unavailable");
    let rc = env::split_paths(&search)
        .filter(|path| path.is_absolute())
        .map(|path| path.join("rc.exe"))
        .find(|path| path.is_file())
        .expect("Windows SDK resource compiler unavailable");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo output directory"));
    fs::copy(icon, out.join("rdc-app-icon.ico")).expect("copy governed icon");
    fs::copy(script, out.join("app.rc")).expect("copy resource declaration");
    let result = Command::new(rc)
        .current_dir(&out)
        .args(["/nologo", "/fo", "app.res", "app.rc"])
        .status()
        .expect("run Windows resource compiler");
    assert!(result.success(), "Windows resource compilation failed");
    println!(
        "cargo::rustc-link-arg-bin=jdc-tunnel-operator-ui={}",
        out.join("app.res").display()
    );
}
