//! Classic DLL injection: CreateRemoteThread + LoadLibraryW, a standard
//! technique. Kept deliberately simple/standard rather than
//! clever — this is the least novel part of the system and the proven
//! approach is good enough; the actual value-add is in hookcore and the
//! MITM proxy, not in a fancier injection primitive.

use anyhow::{bail, Context, Result};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, Process32FirstW, Process32NextW,
    MODULEENTRY32W, PROCESSENTRY32W, TH32CS_SNAPMODULE, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Memory::{
    VirtualAllocEx, VirtualFreeEx, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
};
use windows::Win32::System::Threading::{
    CreateRemoteThread, OpenProcess, QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
    PROCESS_ALL_ACCESS, PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
};
use windows::core::{PCWSTR, PWSTR};

/// `PROCESSENTRY32W` as returned by a Toolhelp32 snapshot, trimmed to what
/// the launch-and-wait-for-child matcher actually needs — the raw
/// snapshot API doesn't expose a command line (only the bare exe name),
/// which is exactly why `query_command_line` exists below: Electron's
/// entire process tree shares one exe name across every role (main,
/// gpu-process, NetworkService, renderer, ...) — only the command line
/// (`--type=...`, `--utility-sub-type=...`) tells them apart.
struct ChildCandidate {
    pid: u32,
    parent_pid: u32,
    name: String,
}

fn snapshot_processes() -> Result<Vec<ChildCandidate>> {
    let mut out = Vec::new();
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)?;
        let mut entry = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                let name = String::from_utf16_lossy(&entry.szExeFile).trim_end_matches('\0').to_string();
                out.push(ChildCandidate { pid: entry.th32ProcessID, parent_pid: entry.th32ParentProcessID, name });
                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        CloseHandle(snapshot).ok();
    }
    Ok(out)
}

/// Reads a target process's full command line via `NtQueryInformationProcess`
/// (`ProcessCommandLineInformation = 60`) — resolved by name at runtime from
/// `ntdll.dll`, same pattern `staticssl.rs` already uses for other NT-layer
/// APIs, rather than pulling in the `windows` crate's separate `Wdk`
/// feature set for one function. Needs only `PROCESS_QUERY_LIMITED_
/// INFORMATION` (the same minimal access `query_image_path` already uses),
/// not a full open — works across a privilege boundary as long as the
/// caller can query the target at all.
fn query_command_line(pid: u32) -> Option<String> {
    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *mut u16,
    }
    type NtQueryInformationProcessFn = unsafe extern "system" fn(
        process_handle: HANDLE,
        process_information_class: u32,
        process_information: *mut core::ffi::c_void,
        process_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
    const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;

    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let ntdll = GetModuleHandleW(windows::core::w!("ntdll.dll")).ok()?;
        let proc_addr = windows::Win32::System::LibraryLoader::GetProcAddress(
            ntdll,
            windows::core::s!("NtQueryInformationProcess"),
        )?;
        let nt_query: NtQueryInformationProcessFn = std::mem::transmute(proc_addr);

        // Windows command lines are capped at 32767 UTF-16 chars; this
        // buffer comfortably covers the UNICODE_STRING header plus the
        // real maximum, in one call, no retry-on-size-mismatch needed.
        let mut buf = vec![0u8; 1 << 16];
        let mut returned: u32 = 0;
        let status = nt_query(
            process,
            PROCESS_COMMAND_LINE_INFORMATION,
            buf.as_mut_ptr() as *mut core::ffi::c_void,
            buf.len() as u32,
            &mut returned,
        );
        CloseHandle(process).ok();
        if status != 0 {
            return None; // NTSTATUS failure -- protected process, etc.
        }

        let us = &*(buf.as_ptr() as *const UnicodeString);
        if us.buffer.is_null() || us.length == 0 {
            return Some(String::new());
        }
        let char_count = (us.length as usize) / 2;
        let slice = std::slice::from_raw_parts(us.buffer, char_count);
        Some(String::from_utf16_lossy(slice))
    }
}

#[derive(Clone, Debug)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    /// Full image path when we could resolve one; `None` for processes we
    /// can't open even at the limited-information level (usually a
    /// protected/system process we couldn't inject into anyway).
    pub path: Option<String>,
}

/// Lists running processes, excluding ones that are clearly part of
/// Windows itself (anything running out of `C:\Windows\...`) or that we
/// can't even query a path for (typically protected system processes we
/// have no realistic chance of injecting into regardless). This is the
/// list the "browse processes" picker in the UI shows — meant to surface
/// the user's own applications, the "Inject into a currently running process" dialog's job.
pub fn list_processes() -> Result<Vec<ProcessInfo>> {
    let windows_dir = std::env::var("WINDIR")
        .unwrap_or_else(|_| r"C:\Windows".to_string())
        .to_ascii_lowercase();

    let mut out = Vec::new();
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)?;
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                let name = String::from_utf16_lossy(&entry.szExeFile)
                    .trim_end_matches('\0')
                    .to_string();
                let pid = entry.th32ProcessID;

                if let Some(path) = query_image_path(pid) {
                    if !path.to_ascii_lowercase().starts_with(&windows_dir) && pid != 0 {
                        out.push(ProcessInfo { pid, name, path: Some(path) });
                    }
                }
                // Processes we can't open (path = None) are silently
                // skipped — almost always protected/system processes,
                // not realistic injection targets, and not what someone
                // testing their own app is looking for in this list.

                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        CloseHandle(snapshot).ok();
    }

    out.sort_by(|a, b| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()));
    Ok(out)
}

fn query_image_path(pid: u32) -> Option<String> {
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = [0u16; 1024];
        let mut size = buf.len() as u32;
        let result = QueryFullProcessImageNameW(
            process,
            PROCESS_NAME_FORMAT(0),
            PWSTR(buf.as_mut_ptr()),
            &mut size,
        );
        CloseHandle(process).ok();
        result.ok()?;
        Some(String::from_utf16_lossy(&buf[..size as usize]))
    }
}

/// Detects a real JVM by checking for `jvm.dll` as a loaded module in the
/// target process, rather than matching the launcher's exe name --
/// `java.exe`/`javaw.exe` are the common case, but a renamed or bundled
/// launcher (e.g. a Spring Boot app packaged with its own launcher exe)
/// would still load this same module. This is the detection signal
/// `[[java_jsse_agent_working]]`'s Alt 1 design settled on. `TH32CS_
/// SNAPMODULE` is a known-flaky snapshot (`ERROR_PARTIAL_COPY` on a
/// genuine race with the target's own module-list mutation), hence the
/// small retry loop rather than trusting a single attempt.
pub fn is_java_process(pid: u32) -> bool {
    for _ in 0..3 {
        if let Some(found) = try_find_jvm_module(pid) {
            return found;
        }
    }
    false
}

fn try_find_jvm_module(pid: u32) -> Option<bool> {
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pid).ok()?;
        let mut entry = MODULEENTRY32W {
            dwSize: std::mem::size_of::<MODULEENTRY32W>() as u32,
            ..Default::default()
        };
        let mut found = false;
        if Module32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                let name = String::from_utf16_lossy(&entry.szModule)
                    .trim_end_matches('\0')
                    .to_ascii_lowercase();
                if name == "jvm.dll" {
                    found = true;
                    break;
                }
                if Module32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        CloseHandle(snapshot).ok();
        Some(found)
    }
}

/// Locates `reflecthook-agent.jar` next to `reflecthook.exe`, mirroring how
/// `inject_pid`/`launch_and_intercept` already locate `hookcore.dll`.
pub fn java_agent_jar_path() -> Option<std::path::PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|dir| dir.join("reflecthook-agent.jar")))
        .filter(|p| p.exists())
}

/// Attaches the Java agent to an already-running JVM via
/// `java -jar reflecthook-agent.jar <pid>` -- the Java-world equivalent of
/// `inject` above, driven through the JDK Attach API (only reachable via
/// `com.sun.tools.attach`, not a native export) rather than
/// CreateRemoteThread. See `java-agent/src/reflecthook/agent/Attacher.java` and
/// `ReflectHookAgent.agentmain`'s doc comment: this retransforms the JSSE pair
/// only, never plain sockets, since dynamic attach onto an
/// already-running JVM was confirmed live to break new TLS handshakes
/// when it also retransforms `java.net.Socket`'s stream classes.
pub fn attach_java_agent(pid: u32, jar_path: &str) -> Result<()> {
    let output = std::process::Command::new("java")
        .arg("-jar")
        .arg(jar_path)
        .arg(pid.to_string())
        .output()
        .context("failed to run 'java' -- is a JDK on PATH?")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("reflecthook-agent attach failed: {}", stderr.trim());
    }
    Ok(())
}

/// Find a running process by (case-insensitive) executable name, e.g.
/// "notepad.exe". Returns the first match's PID.
pub fn find_process_by_name(target_name: &str) -> Result<Option<u32>> {
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)?;
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        let mut found = None;
        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                let name = String::from_utf16_lossy(&entry.szExeFile)
                    .trim_end_matches('\0')
                    .to_string();
                if name.eq_ignore_ascii_case(target_name) {
                    found = Some(entry.th32ProcessID);
                    break;
                }
                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        CloseHandle(snapshot).ok();
        Ok(found)
    }
}

/// Inject `dll_path` into the process identified by `pid` via the standard
/// OpenProcess -> VirtualAllocEx -> WriteProcessMemory -> CreateRemoteThread
/// (calling kernel32!LoadLibraryW) sequence.
///
/// Requires the caller to have debug/admin privileges equivalent to the
/// target process (this does not
/// attempt to bypass any process protection).
pub fn inject(pid: u32, dll_path: &str) -> Result<()> {
    unsafe {
        let process: HANDLE = OpenProcess(PROCESS_ALL_ACCESS, false, pid)
            .context("OpenProcess failed (insufficient privileges, or protected process)")?;

        let mut wide_path: Vec<u16> = dll_path.encode_utf16().chain(std::iter::once(0)).collect();
        let alloc_size = wide_path.len() * 2;

        let remote_mem = VirtualAllocEx(
            process,
            None,
            alloc_size,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        );
        if remote_mem.is_null() {
            CloseHandle(process).ok();
            bail!("VirtualAllocEx failed in target process");
        }

        let write_ok = windows::Win32::System::Diagnostics::Debug::WriteProcessMemory(
            process,
            remote_mem,
            wide_path.as_mut_ptr() as *const _,
            alloc_size,
            None,
        );
        if write_ok.is_err() {
            VirtualFreeEx(process, remote_mem, 0, MEM_RELEASE).ok();
            CloseHandle(process).ok();
            bail!("WriteProcessMemory failed");
        }

        let kernel32 = GetModuleHandleW(PCWSTR(windows::core::w!("kernel32.dll").as_ptr()))
            .context("could not resolve kernel32.dll in this process")?;
        let load_library_addr = windows::Win32::System::LibraryLoader::GetProcAddress(
            kernel32,
            windows::core::s!("LoadLibraryW"),
        )
        .context("could not resolve LoadLibraryW")?;

        let thread = CreateRemoteThread(
            process,
            None,
            0,
            Some(std::mem::transmute(load_library_addr)),
            Some(remote_mem),
            0,
            None,
        )
        .context("CreateRemoteThread failed")?;

        WaitForSingleObject(thread, u32::MAX);
        CloseHandle(thread).ok();
        VirtualFreeEx(process, remote_mem, 0, MEM_RELEASE).ok();
        CloseHandle(process).ok();
    }
    Ok(())
}

/// What to launch, and (optionally) which of its descendant processes to
/// actually inject into instead of the launched process itself —
/// Electron apps need this: the launched exe's NetworkService (the one
/// that actually does TLS) is a *grandchild*, not the launched process,
/// and every process in its tree shares one exe name, so only the
/// command line (`--type=...`) tells them apart.
pub struct LaunchSpec {
    pub exe_path: String,
    pub args: String,
    pub child_name: Option<String>,
    pub child_cmdline_contains: Option<String>,
}

/// Launches `spec.exe_path` and returns the pid to actually inject into:
/// the launched process itself if `spec.child_name` is `None`, otherwise
/// the first matching descendant (at *any* depth, not just a direct
/// child) found within `timeout`.
///
/// Polls at a tight 50ms interval deliberately — real target connections
/// can establish within milliseconds of a process existing, so the whole
/// point of this function (versus launching externally and hand-finding a
/// pid) is winning that race (measured 157ms detect-to-inject with this
/// same polling approach, versus many seconds of human-mediated latency
/// doing it by hand).
pub fn launch_and_find_target(spec: &LaunchSpec, timeout: std::time::Duration) -> Result<u32> {
    let mut command = std::process::Command::new(&spec.exe_path);
    if !spec.args.trim().is_empty() {
        // Simple whitespace split — good enough for the common case;
        // anything needing real shell-style quoting can be launched
        // externally instead and targeted via the plain "inject into a
        // running process" path.
        command.args(spec.args.split_whitespace());
    }
    let launched_pid = command.spawn().context("failed to launch the target process")?.id();

    let Some(child_name) = &spec.child_name else {
        return Ok(launched_pid);
    };

    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Some(pid) = find_matching_descendant(launched_pid, child_name, spec.child_cmdline_contains.as_deref())? {
            return Ok(pid);
        }
        if std::time::Instant::now() >= deadline {
            bail!(
                "launched pid {launched_pid}, but no descendant process named '{child_name}'{} appeared within \
                 {timeout:?}",
                spec.child_cmdline_contains
                    .as_deref()
                    .map(|s| format!(" with command line containing '{s}'"))
                    .unwrap_or_default(),
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// Finds a descendant of `root_pid` (any depth — a transitive closure
/// over the process tree, not just direct children) whose exe name
/// matches `name` and, if given, whose command line contains
/// `cmdline_contains`.
fn find_matching_descendant(root_pid: u32, name: &str, cmdline_contains: Option<&str>) -> Result<Option<u32>> {
    let processes = snapshot_processes()?;

    let mut descendants = std::collections::HashSet::new();
    descendants.insert(root_pid);
    // Transitive closure: repeatedly add any process whose parent is
    // already known to be a descendant, until a pass adds nothing new.
    // Bounded by the real (small) process count, never unbounded.
    loop {
        let mut added = false;
        for p in &processes {
            if descendants.contains(&p.parent_pid) && descendants.insert(p.pid) {
                added = true;
            }
        }
        if !added {
            break;
        }
    }

    for p in &processes {
        if p.pid == root_pid || !descendants.contains(&p.pid) || !p.name.eq_ignore_ascii_case(name) {
            continue;
        }
        if let Some(needle) = cmdline_contains {
            let Some(cmdline) = query_command_line(p.pid) else { continue };
            if !cmdline.contains(needle) {
                continue;
            }
        }
        return Ok(Some(p.pid));
    }
    Ok(None)
}

/// Terminates `pid` outright — the "Close" action for the Settings tab's
/// "Injected PIDs" list. There's no clean way to detach an in-process
/// hook or a Java agent once attached (unloading a DLL from a process
/// whose code may be executing inside it mid-call is a well-known good
/// way to crash it, and the Java agent has no "please disconnect"
/// protocol at all), so "stop this injection" and "stop this process"
/// are the same operation here — an explicit, agreed tradeoff, not an
/// oversight.
pub fn kill_process(pid: u32) -> Result<()> {
    unsafe {
        let process = OpenProcess(PROCESS_TERMINATE, false, pid)
            .context("OpenProcess(PROCESS_TERMINATE) failed (insufficient privileges, or the process already exited)")?;
        let result = TerminateProcess(process, 1);
        CloseHandle(process).ok();
        result.context("TerminateProcess failed")?;
    }
    Ok(())
}
