// Copies the Java-agent fat jar next to reflecthook.exe so Java-target
// detection/attach (`injector::java_agent_jar_path`) can find it without a
// manual step -- `java-agent/` is a plain javac/jar project (built via its
// own `build.sh`), not a Cargo crate, so cargo never places its output in
// `target/<profile>/` on its own the way it does for workspace `cdylib`
// crates like `hookcore`.
fn main() {
    embed_exe_icon();
    let jar = concat!(env!("CARGO_MANIFEST_DIR"), "/../../java-agent/reflecthook-agent.jar");
    println!("cargo:rerun-if-changed={jar}");

    let Ok(out_dir) = std::env::var("OUT_DIR") else { return };
    // OUT_DIR is target/<profile>/build/reflecthook-<hash>/out; the
    // actual exe lives three levels up, at target/<profile>/.
    let Some(target_dir) = std::path::Path::new(&out_dir).ancestors().nth(3) else { return };

    if std::path::Path::new(jar).exists() {
        let _ = std::fs::copy(jar, target_dir.join("reflecthook-agent.jar"));
    }
}

/// Gives reflecthook.exe its icon (Explorer, taskbar, Alt-Tab). Non-fatal: if
/// the Windows resource compiler isn't available the exe is simply built
/// without an embedded icon (the window icon is set at runtime regardless).
fn embed_exe_icon() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    println!("cargo:rerun-if-env-changed=REFLECTHOOK_VERSION");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut res = winresource::WindowsResource::new();
    res.set_icon("assets/icon.ico");
    res.set("ProductName", "ReflectHook");
    res.set("FileDescription", "ReflectHook");
    if let Ok(v) = std::env::var("REFLECTHOOK_VERSION") {
        let v = v.trim_start_matches('v').to_string();
        res.set("FileVersion", &v);
        res.set("ProductVersion", &v);
    }
    if let Err(e) = res.compile() {
        println!("cargo:warning=could not embed the exe icon: {e}");
    }
}
