use crate::config::AppConfig;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::c_void;
use std::fs;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{
    GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

pub const RESTORE_STATE_ARG: &str = "--restore-state";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedLogFilter {
    pub selected_config_ids: Vec<u32>,
    pub custom_ids_input: String,
    pub use_custom_ids: bool,
}

/// Повний стан сесії UI, який передається новому підвищеному (UAC) екземпляру `EventViewer.exe`,
/// щоб після підтвердження прав адміністратора одразу відобразити саме вибрані журнали та фільтри.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElevationHandoffState {
    pub config_path: PathBuf,
    pub config: AppConfig,
    pub selected_log_name: Option<String>,
    pub log_filters: HashMap<String, SavedLogFilter>,
    pub global_custom_ids_input: String,
    pub use_global_custom_ids: bool,
    pub search_query: String,
    pub show_critical: bool,
    pub show_error: bool,
    pub show_warning: bool,
    pub show_info: bool,
    pub show_verbose: bool,
    pub time_filter_idx: u8,
    pub dark_mode: bool,
}

/// Перевіряє, чи запущений поточний процес із правами адміністратора (Elevated Token).
pub fn is_process_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }

        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast::<c_void>(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);

        ok != 0 && elevation.TokenIsElevated != 0
    }
}

/// Повертає шлях до тимчасового файлу стану, якщо програму запущено з `--restore-state <path>`.
pub fn parse_restore_state_arg() -> Option<PathBuf> {
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        if arg == RESTORE_STATE_ARG {
            return args.next().map(PathBuf::from);
        }
    }
    None
}

/// Зчитує переданий стан сесії з тимчасового JSON-файлу і видаляє його.
pub fn take_handoff_state(path: &Path) -> Result<ElevationHandoffState, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Не вдалося прочитати стан сесії '{}': {e}", path.display()))?;
    let _ = fs::remove_file(path);
    serde_json::from_str(&raw)
        .map_err(|e| format!("Помилка розбору стану сесії після підвищення прав: {e}"))
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Зберігає стан вибору журналів/фільтрів у тимчасовий файл і перезапускає `EventViewer.exe`
/// через UAC (`ShellExecuteW` з дієсловом `"runas"`).
pub fn relaunch_elevated(state: &ElevationHandoffState) -> Result<(), String> {
    let exe_path = std::env::current_exe()
        .map_err(|e| format!("Не вдалося визначити шлях до EventViewer.exe: {e}"))?;

    let temp_file = std::env::temp_dir().join(format!(
        "EventViewer_elevate_{}_{}.json",
        std::process::id(),
        chrono::Utc::now().timestamp_millis()
    ));

    let json = serde_json::to_string(state)
        .map_err(|e| format!("Не вдалося зберегти стан сесії перед UAC: {e}"))?;
    fs::write(&temp_file, json)
        .map_err(|e| format!("Не вдалося записати тимчасовий файл сесії: {e}"))?;

    let temp_str = temp_file.to_string_lossy().replace('"', "\\\"");
    let params = format!("{RESTORE_STATE_ARG} \"{temp_str}\"");
    let cwd = std::env::current_dir().unwrap_or_else(|_| {
        exe_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    });

    let verb_w = to_wide_null("runas");
    let exe_w = to_wide_null(&exe_path.to_string_lossy());
    let params_w = to_wide_null(&params);
    let cwd_w = to_wide_null(&cwd.to_string_lossy());

    let result = unsafe {
        ShellExecuteW(
            ptr::null_mut(),
            verb_w.as_ptr(),
            exe_w.as_ptr(),
            params_w.as_ptr(),
            cwd_w.as_ptr(),
            SW_SHOWNORMAL,
        )
    };

    let code = result as isize;
    if code > 32 {
        Ok(())
    } else {
        let _ = fs::remove_file(&temp_file);
        if code == 5 {
            Err("Запит прав адміністратора (UAC) скасовано користувачем.".to_string())
        } else {
            Err(format!(
                "Не вдалося запустити EventViewer від імені адміністратора (ShellExecute код {code})."
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_handoff_state_and_cleans_up() {
        let mut filters = HashMap::new();
        filters.insert(
            "Security".to_string(),
            SavedLogFilter {
                selected_config_ids: vec![4624, 4625],
                custom_ids_input: "4672".to_string(),
                use_custom_ids: true,
            },
        );
        let state = ElevationHandoffState {
            config_path: PathBuf::from("config.json"),
            config: AppConfig::default(),
            selected_log_name: Some("Security".to_string()),
            log_filters: filters,
            global_custom_ids_input: String::new(),
            use_global_custom_ids: true,
            search_query: "logon".to_string(),
            show_critical: true,
            show_error: true,
            show_warning: true,
            show_info: true,
            show_verbose: false,
            time_filter_idx: 2,
            dark_mode: true,
        };

        let tmp = std::env::temp_dir().join(format!(
            "EventViewer_test_handoff_{}.json",
            std::process::id()
        ));
        fs::write(&tmp, serde_json::to_string(&state).unwrap()).unwrap();
        assert!(tmp.exists());

        let restored = take_handoff_state(&tmp).expect("should restore state");
        assert!(!tmp.exists(), "handoff file should be removed after read");
        assert_eq!(restored.selected_log_name.as_deref(), Some("Security"));
        assert_eq!(restored.search_query, "logon");
        assert_eq!(restored.time_filter_idx, 2);
        assert!(restored.dark_mode);
        assert_eq!(
            restored.log_filters["Security"].selected_config_ids,
            vec![4624, 4625]
        );
    }
}
