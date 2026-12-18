//! reflecthook: the single packaged .exe. Owns the GUI, the local CA,
//! the TLS MITM proxy, the rules engine, and injection into target
//! processes. Talks to injected `hookcore` instances over named pipes.
//!
//! Architecture note: everything here runs as one native process with one
//! window. No browser, no separate server to start by hand — launching
//! this binary *is* starting the tool.

// Release builds are a pure GUI app: no console window. Debug builds keep the
// console so `cargo run` still shows logs. Release logs go to a file instead
// (see `init_logging`) and a fatal startup error is shown in a dialog.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod ca;
mod grpc;
mod http1;
mod http2;
mod injector;
mod intercept;
mod ipc;
mod pcap;
mod proxy;
mod quic;
mod rules;
mod theme;
mod ui;
mod websocket;

use eframe::egui;

/// Debug builds log to the console; release builds have no console, so they
/// log to `%LOCALAPPDATA%\ReflectHook\reflecthook.log` (truncated at each start).
fn init_logging() {
    if cfg!(debug_assertions) {
        tracing_subscriber::fmt::init();
        return;
    }
    let file = std::env::var_os("LOCALAPPDATA")
        .map(|d| std::path::PathBuf::from(d).join("ReflectHook"))
        .and_then(|dir| std::fs::create_dir_all(&dir).ok().map(|_| dir.join("reflecthook.log")))
        .and_then(|path| std::fs::File::create(path).ok());
    if let Some(file) = file {
        tracing_subscriber::fmt()
            .with_writer(std::sync::Mutex::new(file))
            .with_ansi(false)
            .init();
    }
}

fn main() {
    init_logging();
    if let Err(e) = run() {
        tracing::error!("fatal: {e}");
        rfd::MessageDialog::new()
            .set_level(rfd::MessageLevel::Error)
            .set_title("ReflectHook could not start")
            .set_description(format!(
                "{e}\n\nDetails are in %LOCALAPPDATA%\\ReflectHook\\reflecthook.log"
            ))
            .show();
        std::process::exit(1);
    }
}

/// Which graphics adapter is drawing the window, e.g. "NVIDIA GeForce ... (DiscreteGpu)".
pub static RENDERER: std::sync::OnceLock<String> = std::sync::OnceLock::new();
/// Set by the UI when its first frame has been drawn (the watchdog's signal).
pub static FIRST_FRAME_DRAWN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn force_software_marker() -> Option<std::path::PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|d| std::path::PathBuf::from(d).join("ReflectHook").join("force-software-render"))
}

/// True when rendering must use the CPU: `--software-render`, the
/// `REFLECTHOOK_SOFTWARE_RENDER` environment variable, or the marker file the
/// watchdog leaves behind after a GPU start-up that never produced a frame.
pub fn software_forced() -> bool {
    std::env::args().any(|a| a == "--software-render")
        || std::env::var_os("REFLECTHOOK_SOFTWARE_RENDER").is_some()
        || force_software_marker().is_some_and(|p| p.exists())
}

/// Removes the marker so the next start tries the GPU again.
pub fn allow_gpu_again() {
    if let Some(p) = force_software_marker() {
        let _ = std::fs::remove_file(p);
    }
}

/// If the first frame hasn't been drawn after 20 seconds, the GPU path is
/// hung: leave the marker, restart in CPU mode and exit this instance.
fn start_gpu_watchdog() {
    std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_secs(20));
        if FIRST_FRAME_DRAWN.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        tracing::error!("no frame drawn after 20 s on the GPU path; restarting in software-render mode");
        if let Some(marker) = force_software_marker() {
            if let Some(dir) = marker.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            let _ = std::fs::write(marker, "the GPU start-up did not produce a frame; delete this file to try the GPU again\n");
        }
        if let Ok(exe) = std::env::current_exe() {
            let _ = std::process::Command::new(exe).arg("--software-render").spawn();
        }
        std::process::exit(0);
    });
}

fn run() -> eframe::Result<()> {
    // Rendering: use the real GPU when there is one, the CPU (DX12's WARP
    // software rasterizer) when there isn't, or when GPU start-up proved
    // unreliable on this machine (see `software_forced`).
    //
    // History: an earlier version always rendered on the CPU because on one
    // old development PC the GPU path stalled the whole process at start-up
    // (window created, nothing ever drawn, no error). A hang can't be caught
    // by a plain fallback, so `start_gpu_watchdog` watches for the first
    // frame and, if it never comes, restarts the app in CPU mode and
    // remembers that choice.
    let software = software_forced();
    let mut wgpu_setup = egui_wgpu::WgpuSetupCreateNew::without_display_handle();
    wgpu_setup.instance_descriptor.backends = egui_wgpu::wgpu::Backends::DX12;
    wgpu_setup.power_preference = egui_wgpu::wgpu::PowerPreference::HighPerformance;
    wgpu_setup.native_adapter_selector = Some(std::sync::Arc::new(move |adapters, surface| {
        use egui_wgpu::wgpu::DeviceType;
        let rank = |t: DeviceType| match t {
            DeviceType::DiscreteGpu => 0,
            DeviceType::IntegratedGpu => 1,
            DeviceType::VirtualGpu => 2,
            DeviceType::Other => 3,
            DeviceType::Cpu => 4,
        };
        let usable = adapters
            .iter()
            .filter(|a| surface.map_or(true, |s| a.is_surface_supported(s)))
            .filter(|a| !software || a.get_info().device_type == DeviceType::Cpu);
        let pick = usable.min_by_key(|a| rank(a.get_info().device_type));
        match pick {
            Some(adapter) => {
                let info = adapter.get_info();
                let text = format!("{} ({:?})", info.name, info.device_type);
                tracing::info!("renderer: {text}");
                let _ = RENDERER.set(text);
                Ok(adapter.clone())
            }
            None => Err("no usable graphics adapter was found -- is DX12 available on this system?".to_string()),
        }
    }));
    if !software {
        start_gpu_watchdog();
    }

    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([990.0, 648.0])
            .with_icon(
                eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon-256.png"))
                    .expect("bundled window icon is a valid PNG"),
            )
            .with_min_inner_size([630.0, 378.0]),
        wgpu_options: egui_wgpu::WgpuConfiguration {
            wgpu_setup: egui_wgpu::WgpuSetup::CreateNew(wgpu_setup),
            ..Default::default()
        },
        ..Default::default()
    };

    eframe::run_native(
        "ReflectHook",
        native_options,
        Box::new(|cc| Ok(Box::new(ui::App::new(cc)))),
    )
}
