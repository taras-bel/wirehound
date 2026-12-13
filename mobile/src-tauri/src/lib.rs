//! WireHound mobile shell: Tauri commands that launch the WireHound engine.

use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, Manager, State};

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JobConfig {
    pub input: String,
    pub iface: String,
    pub timer: u32,
    pub passive_arp: bool,
    pub search_vlan: bool,
    pub summary: bool,
    pub filter: String,
    pub json: String,
}

#[derive(Clone, Serialize)]
pub struct LineEvent {
    pub line: String,
    pub kind: String,
}

#[derive(Default)]
pub struct JobState {
    child: Arc<Mutex<Option<Child>>>,
    running: Arc<AtomicBool>,
}

fn engine_path(app: &AppHandle) -> Option<std::path::PathBuf> {
    if let Ok(p) = std::env::var("WIREHOUND_BIN") {
        return Some(std::path::PathBuf::from(p));
    }
    let exe_name = if cfg!(windows) { "wirehound.exe" } else { "wirehound" };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for cand in [dir.join(exe_name), dir.join("resources").join(exe_name)] {
                if cand.exists() {
                    return Some(cand);
                }
            }
        }
    }
    if let Ok(res) = app.path().resource_dir() {
        let cand = res.join(exe_name);
        if cand.exists() {
            return Some(cand);
        }
    }
    None
}

fn build_args(cfg: &JobConfig) -> Vec<String> {
    let mut a = Vec::new();
    if !cfg.iface.is_empty() {
        a.push("--interface".into());
        a.push(cfg.iface.clone());
        if cfg.timer > 0 {
            a.push("--timer".into());
            a.push(cfg.timer.to_string());
        }
    } else {
        a.push("--input".into());
        a.push(cfg.input.clone());
    }
    if cfg.passive_arp {
        a.push("--passive-arp".into());
    }
    if cfg.search_vlan {
        a.push("--search-vlan".into());
    }
    if cfg.summary {
        a.push("--summary".into());
    }
    if !cfg.filter.is_empty() {
        a.push("--filter".into());
        a.push(cfg.filter.clone());
    }
    if !cfg.json.is_empty() {
        a.push("--json".into());
        a.push(cfg.json.clone());
    }
    a
}

fn spawn_engine(app: &AppHandle, cfg: &JobConfig) -> Result<Child, String> {
    let bin = engine_path(app)
        .ok_or_else(|| "WireHound engine binary not found (set WIREHOUND_BIN or bundle it)".to_string())?;
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;

    #[cfg(target_os = "android")]
    {
        // Live capture needs root; cold mode (file input) runs as the app.
        if !cfg.iface.is_empty() {
            let args = build_args(cfg);
            let mut cmdline = format!("\"{}\"", bin.display());
            for a in &args {
                cmdline.push(' ');
                cmdline.push_str(&format!("\"{}\"", a.replace('"', "\\\"")));
            }
            return Command::new("su")
                .arg("-c")
                .arg(cmdline)
                .current_dir(&dir)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("cannot run su (root required for live capture): {e}"));
        }
    }
    Command::new(&bin)
        .args(build_args(cfg))
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot start {}: {e}", bin.display()))
}

fn spawn_reader<R: std::io::Read + Send + 'static>(app: AppHandle, stream: R, kind: &'static str) {
    std::thread::spawn(move || {
        let reader = BufReader::new(stream);
        for line in reader.lines().map_while(Result::ok) {
            let _ = app.emit("job-line", LineEvent { line, kind: kind.to_string() });
        }
    });
}

#[tauri::command]
async fn start_job(app: AppHandle, state: State<'_, JobState>, cfg: JobConfig) -> Result<(), String> {
    if state.running.swap(true, Ordering::SeqCst) {
        return Err("a job is already running".to_string());
    }
    let mut child = match spawn_engine(&app, &cfg) {
        Ok(c) => c,
        Err(e) => {
            state.running.store(false, Ordering::SeqCst);
            return Err(e);
        }
    };
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let child_slot = state.child.clone();
    if let Ok(mut slot) = child_slot.lock() {
        *slot = Some(child);
    }
    if let Some(out) = stdout {
        spawn_reader(app.clone(), out, "out");
    }
    if let Some(err) = stderr {
        spawn_reader(app.clone(), err, "err");
    }

    let running = state.running.clone();
    let waiter_slot = state.child.clone();
    let app2 = app.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_millis(200));
        let mut guard = match waiter_slot.lock() {
            Ok(g) => g,
            Err(_) => break,
        };
        match guard.as_mut() {
            Some(c) => match c.try_wait() {
                Ok(Some(status)) => {
                    *guard = None;
                    running.store(false, Ordering::SeqCst);
                    let msg = if status.success() {
                        String::new()
                    } else {
                        format!("exit code {:?}", status.code())
                    };
                    let _ = app2.emit("job-finished", msg);
                    break;
                }
                Ok(None) => {}
                Err(_) => {
                    *guard = None;
                    running.store(false, Ordering::SeqCst);
                    break;
                }
            },
            None => break,
        }
    });
    Ok(())
}

#[tauri::command]
fn stop_job(state: State<'_, JobState>) -> Result<(), String> {
    if let Ok(mut guard) = state.child.lock() {
        if let Some(child) = guard.as_mut() {
            let _ = child.kill();
        }
    }
    Ok(())
}

#[tauri::command]
fn export_log(app: AppHandle, text: String) -> Result<String, String> {
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let path = dir.join(format!("wirehound-log-{}.txt", ts));
    std::fs::write(&path, text).map_err(|e| e.to_string())?;
    Ok(path.display().to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let result = tauri::Builder::default()
        .manage(JobState::default())
        .invoke_handler(tauri::generate_handler![start_job, stop_job, export_log])
        .run(tauri::generate_context!());
    if let Err(e) = result {
        eprintln!("wirehound-mobile: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn args_reflect_options() {
        let cfg = JobConfig {
            input: "in.pcap".into(),
            iface: String::new(),
            timer: 5,
            passive_arp: true,
            search_vlan: true,
            summary: true,
            filter: "cdp".into(),
            json: "out.json".into(),
        };
        assert_eq!(
            build_args(&cfg).join(" "),
            "--input in.pcap --passive-arp --search-vlan --summary --filter cdp --json out.json"
        );
        let hot = JobConfig { iface: "eth0".into(), ..cfg };
        assert_eq!(
            build_args(&hot).join(" "),
            "--interface eth0 --timer 5 --passive-arp --search-vlan --summary --filter cdp --json out.json"
        );
    }
}
