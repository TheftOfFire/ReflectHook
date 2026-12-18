//! `CreateProcessA`/`CreateProcessW` hooks on `kernel32.dll`, used for
//! auto-injecting into child processes the target spawns. Carries no
//! application data itself; the only thing captured is the new process's
//! pid from the (real, unmodified) call's own output, reported to the
//! engine so *it* can decide whether to inject into the child — hookcore
//! has no injection capability of its own, only the engine does.
//!
//! Every other parameter is forwarded completely untouched — this hook
//! never alters process creation, only observes it after the real call
//! has already succeeded.

use retour::GenericDetour;
use std::sync::OnceLock;

/// ABI-compatible with the real `PROCESS_INFORMATION` (`{hProcess,
/// hThread: HANDLE; dwProcessId, dwThreadId: DWORD}`); defined directly
/// here for the same reason as `winsock::WsaBuf` — avoids chasing the
/// exact windows-rs feature/type for a struct we only read one field of.
#[repr(C)]
struct ProcessInformation {
    h_process: *mut core::ffi::c_void,
    h_thread: *mut core::ffi::c_void,
    dw_process_id: u32,
    dw_thread_id: u32,
}

type CreateProcessWFn = unsafe extern "system" fn(
    *const u16,
    *mut u16,
    *mut core::ffi::c_void,
    *mut core::ffi::c_void,
    i32,
    u32,
    *mut core::ffi::c_void,
    *const u16,
    *mut core::ffi::c_void,
    *mut ProcessInformation,
) -> i32;

type CreateProcessAFn = unsafe extern "system" fn(
    *const u8,
    *mut u8,
    *mut core::ffi::c_void,
    *mut core::ffi::c_void,
    i32,
    u32,
    *mut core::ffi::c_void,
    *const u8,
    *mut core::ffi::c_void,
    *mut ProcessInformation,
) -> i32;

static CREATE_PROCESS_W_HOOK: OnceLock<GenericDetour<CreateProcessWFn>> = OnceLock::new();
static CREATE_PROCESS_A_HOOK: OnceLock<GenericDetour<CreateProcessAFn>> = OnceLock::new();

unsafe extern "system" fn hooked_create_process_w(
    application_name: *const u16,
    command_line: *mut u16,
    process_attrs: *mut core::ffi::c_void,
    thread_attrs: *mut core::ffi::c_void,
    inherit_handles: i32,
    creation_flags: u32,
    environment: *mut core::ffi::c_void,
    current_directory: *const u16,
    startup_info: *mut core::ffi::c_void,
    process_information: *mut ProcessInformation,
) -> i32 {
    let result = crate::hooks::wait_for_hook(&CREATE_PROCESS_W_HOOK).call(
        application_name,
        command_line,
        process_attrs,
        thread_attrs,
        inherit_handles,
        creation_flags,
        environment,
        current_directory,
        startup_info,
        process_information,
    );
    report_if_spawned(result, process_information);
    result
}

unsafe extern "system" fn hooked_create_process_a(
    application_name: *const u8,
    command_line: *mut u8,
    process_attrs: *mut core::ffi::c_void,
    thread_attrs: *mut core::ffi::c_void,
    inherit_handles: i32,
    creation_flags: u32,
    environment: *mut core::ffi::c_void,
    current_directory: *const u8,
    startup_info: *mut core::ffi::c_void,
    process_information: *mut ProcessInformation,
) -> i32 {
    let result = crate::hooks::wait_for_hook(&CREATE_PROCESS_A_HOOK).call(
        application_name,
        command_line,
        process_attrs,
        thread_attrs,
        inherit_handles,
        creation_flags,
        environment,
        current_directory,
        startup_info,
        process_information,
    );
    report_if_spawned(result, process_information);
    result
}

unsafe fn report_if_spawned(result: i32, process_information: *mut ProcessInformation) {
    if result != 0 && !process_information.is_null() {
        let pid = (*process_information).dw_process_id;
        crate::hooks::report_diagnostic(format!("CreateProcess hook fired, child pid {pid}, notifying engine"));
        if let Some(engine) = crate::ENGINE_CONNECTION.get() {
            if let Err(e) = engine.send(&shared::HookToEngine::ChildProcessSpawned { pid }) {
                crate::hooks::report_diagnostic(format!("failed to report ChildProcessSpawned: {e}"));
            }
        } else {
            crate::hooks::report_diagnostic("ChildProcessSpawned: no engine connection".to_string());
        }
    }
}

pub fn install() {
    install_one::<CreateProcessWFn>("CreateProcessW", hooked_create_process_w, &CREATE_PROCESS_W_HOOK);
    install_one::<CreateProcessAFn>("CreateProcessA", hooked_create_process_a, &CREATE_PROCESS_A_HOOK);
}

pub fn uninstall() {
    if let Some(hook) = CREATE_PROCESS_W_HOOK.get() {
        unsafe { let _ = hook.disable(); }
    }
    if let Some(hook) = CREATE_PROCESS_A_HOOK.get() {
        unsafe { let _ = hook.disable(); }
    }
}

fn install_one<F>(export: &str, detour: F, slot: &OnceLock<GenericDetour<F>>)
where
    F: retour::Function + Copy,
{
    let Some(target_ptr) = crate::hooks::resolve_export("kernel32.dll", export) else {
        crate::hooks::report_diagnostic(format!("kernel32.dll!{export} not loaded in this process, skipping"));
        return;
    };
    let target: F = unsafe { std::mem::transmute_copy(&target_ptr) };
    match unsafe { GenericDetour::<F>::new(target, detour) } {
        Ok(hook) => {
            if let Err(e) = unsafe { hook.enable() } {
                crate::hooks::report_diagnostic(format!("failed to enable hook for kernel32.dll!{export}: {e}"));
                return;
            }
            let _ = slot.set(hook);
            crate::hooks::report_diagnostic(format!("hook installed and enabled: kernel32.dll!{export}"));
        }
        Err(e) => {
            crate::hooks::report_diagnostic(format!("failed to create detour for kernel32.dll!{export}: {e}"));
        }
    }
}
