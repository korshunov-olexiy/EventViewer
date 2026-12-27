use chrono::{DateTime, Datelike, Duration, Local, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Запис коду події у config.json: підтримує як просте число `6005`,
/// так і об'єкт `{"id": 6005, "name": "..."}` (або alias `"description"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EventIdEntry {
    pub id: u32,
    #[serde(default)]
    pub name: String,
}

impl EventIdEntry {
    pub fn new(id: u32, name: impl Into<String>) -> Self {
        Self {
            id,
            name: name.into(),
        }
    }
}

impl<'de> Deserialize<'de> for EventIdEntry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum RawEventId {
            Number(u32),
            Object {
                id: u32,
                #[serde(default, alias = "description", alias = "title", alias = "label")]
                name: String,
            },
        }

        match RawEventId::deserialize(deserializer)? {
            RawEventId::Number(id) => Ok(EventIdEntry {
                id,
                name: String::new(),
            }),
            RawEventId::Object { id, name } => Ok(EventIdEntry { id, name }),
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_max_events() -> usize {
    500
}

fn default_window_width() -> f32 {
    1380.0
}

fn default_window_height() -> f32 {
    860.0
}

/// Збережений стан головного вікна програми у `config.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WindowState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<f32>,
    #[serde(default = "default_window_width")]
    pub width: f32,
    #[serde(default = "default_window_height")]
    pub height: f32,
    #[serde(default)]
    pub maximized: bool,
    #[serde(default)]
    pub fullscreen: bool,
}

impl Default for WindowState {
    fn default() -> Self {
        Self {
            x: None,
            y: None,
            width: default_window_width(),
            height: default_window_height(),
            maximized: false,
            fullscreen: false,
        }
    }
}

impl WindowState {
    pub fn sanitized(mut self) -> Self {
        let valid_coord = |v: f32| v.is_finite() && (-10_000.0..=20_000.0).contains(&v);
        self.x = self.x.filter(|&v| valid_coord(v)).map(f32::round);
        self.y = self.y.filter(|&v| valid_coord(v)).map(f32::round);
        if self.x.is_none() || self.y.is_none() {
            self.x = None;
            self.y = None;
        }
        self.width = if self.width.is_finite() {
            self.width.round().clamp(920.0, 16_000.0)
        } else {
            default_window_width()
        };
        self.height = if self.height.is_finite() {
            self.height.round().clamp(600.0, 10_000.0)
        } else {
            default_window_height()
        };
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogConfig {
    /// Точна назва каналу Windows Event Log (наприклад, "System", "Application",
    /// "Microsoft-Windows-PowerShell/Operational").
    pub name: String,
    /// Зручна назва для відображення в інтерфейсі (необов'язково).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Чи активний журнал для завантаження за замовчуванням.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Індивідуальний список кодів подій для цього системного журналу.
    #[serde(default)]
    pub event_ids: Vec<EventIdEntry>,
}

impl LogConfig {
    pub fn label(&self) -> &str {
        self.display_name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&self.name)
    }

    pub fn event_name(&self, event_id: u32) -> Option<&str> {
        self.event_ids
            .iter()
            .find(|e| e.id == event_id)
            .map(|e| e.name.as_str())
            .filter(|s| !s.trim().is_empty())
    }
}

/// Режим обмеження вибірки подій із кожного системного журналу.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryLimitMode {
    #[default]
    Count,
    Today,
    Week,
    DateRange,
    All,
}

/// Діапазон дат у UTC для XPath-запиту Windows Event Log (`TimeCreated/@SystemTime`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DateRangeFilter {
    pub start_utc_ms: i64,
    pub end_utc_ms: i64,
    pub start_iso_utc: String,
    pub end_iso_utc: String,
}

pub fn default_date_from() -> String {
    let today = Local::now().date_naive();
    let first = NaiveDate::from_ymd_opt(today.year(), today.month(), 1).unwrap_or(today);
    first.format("%d.%m.%Y").to_string()
}

pub fn default_date_to() -> String {
    let today = Local::now().date_naive();
    let (next_y, next_m) = if today.month() == 12 {
        (today.year() + 1, 1)
    } else {
        (today.year(), today.month() + 1)
    };
    let last = NaiveDate::from_ymd_opt(next_y, next_m, 1)
        .and_then(|d| d.pred_opt())
        .unwrap_or(today);
    last.format("%d.%m.%Y").to_string()
}

fn parse_local_datetime(input: &str, is_end: bool) -> Result<DateTime<Utc>, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("Вкажіть дату (наприклад, 01.12.2026)".to_string());
    }

    let dt_formats = [
        "%d.%m.%Y %H:%M:%S",
        "%d.%m.%Y %H:%M",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
    ];
    for fmt in dt_formats {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(s, fmt) {
            let local_dt = Local
                .from_local_datetime(&ndt)
                .earliest()
                .or_else(|| Local.from_local_datetime(&ndt).latest())
                .ok_or_else(|| format!("Не вдалося перетворити локальний час: '{s}'"))?;
            return Ok(local_dt.with_timezone(&Utc));
        }
    }

    let date_formats = ["%d.%m.%Y", "%Y-%m-%d"];
    for fmt in date_formats {
        if let Ok(date) = NaiveDate::parse_from_str(s, fmt) {
            let time = if is_end {
                NaiveTime::from_hms_milli_opt(23, 59, 59, 999).unwrap()
            } else {
                NaiveTime::from_hms_milli_opt(0, 0, 0, 0).unwrap()
            };
            let ndt = date.and_time(time);
            let local_dt = Local
                .from_local_datetime(&ndt)
                .earliest()
                .or_else(|| Local.from_local_datetime(&ndt).latest())
                .ok_or_else(|| format!("Не вдалося перетворити локальну дату: '{s}'"))?;
            return Ok(local_dt.with_timezone(&Utc));
        }
    }

    Err(format!(
        "Некоректний формат дати '{s}' (використовуйте ДД.ММ.РРРР, напр. 01.12.2026)"
    ))
}

/// Парсить період `з .. по ..` у локальному часі та перетворює в UTC-діапазон для `wevtapi.dll`.
pub fn parse_date_range_local(from_str: &str, to_str: &str) -> Result<DateRangeFilter, String> {
    let start_utc = parse_local_datetime(from_str, false)?;
    let end_utc = parse_local_datetime(to_str, true)?;

    if start_utc > end_utc {
        return Err("Початкова дата ('з') не може бути пізніше за кінцеву ('по')".to_string());
    }

    Ok(DateRangeFilter {
        start_utc_ms: start_utc.timestamp_millis(),
        end_utc_ms: end_utc.timestamp_millis(),
        start_iso_utc: start_utc.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
        end_iso_utc: end_utc.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
    })
}

/// Будує UTC-діапазон для режиму «Сьогодні» (від 00:00:00.000 до 23:59:59.999 локального дня).
pub fn today_date_range_local() -> DateRangeFilter {
    let today = Local::now().date_naive();
    let s = today.format("%d.%m.%Y").to_string();
    parse_date_range_local(&s, &s).expect("today date range is always valid")
}

/// Будує UTC-діапазон для режиму «Тиждень» (останні 7 днів включно із сьогоднішнім).
pub fn week_date_range_local() -> DateRangeFilter {
    let today = Local::now().date_naive();
    let start = today - Duration::days(7);
    let from_s = start.format("%d.%m.%Y").to_string();
    let to_s = today.format("%d.%m.%Y").to_string();
    parse_date_range_local(&from_s, &to_s).expect("week date range is always valid")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default = "default_max_events")]
    pub max_events_per_log: usize,
    #[serde(default)]
    pub query_limit_mode: QueryLimitMode,
    #[serde(default = "default_date_from")]
    pub date_from: String,
    #[serde(default = "default_date_to")]
    pub date_to: String,
    #[serde(default)]
    pub dark_mode: bool,
    #[serde(default)]
    pub window: WindowState,
    #[serde(default)]
    pub logs: Vec<LogConfig>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            max_events_per_log: 500,
            query_limit_mode: QueryLimitMode::Count,
            date_from: default_date_from(),
            date_to: default_date_to(),
            dark_mode: false,
            window: WindowState::default(),
            logs: vec![
                LogConfig {
                    name: "System".to_string(),
                    display_name: Some("Система (System)".to_string()),
                    enabled: true,
                    event_ids: vec![
                        EventIdEntry::new(41, "Kernel-Power: неочікуване перезавантаження або вимкнення"),
                        EventIdEntry::new(1074, "Заплановане перезавантаження або вимкнення системи"),
                        EventIdEntry::new(6005, "Запуск служби журналу подій Windows"),
                        EventIdEntry::new(6006, "Коректна зупинка служби журналу подій"),
                        EventIdEntry::new(6008, "Неочікуване завершення роботи системи"),
                        EventIdEntry::new(7036, "Зміна стану системної служби"),
                        EventIdEntry::new(7040, "Зміна типу запуску служби"),
                        EventIdEntry::new(7045, "Встановлено нову службу в системі"),
                    ],
                },
                LogConfig {
                    name: "Application".to_string(),
                    display_name: Some("Застосунки (Application)".to_string()),
                    enabled: true,
                    event_ids: vec![
                        EventIdEntry::new(1000, "Критична помилка застосунку (Application Error)"),
                        EventIdEntry::new(1001, "Звіт про помилку Windows (Windows Error Reporting)"),
                        EventIdEntry::new(1002, "Зависання застосунку (Application Hang)"),
                        EventIdEntry::new(1026, "Помилка .NET Runtime"),
                        EventIdEntry::new(11707, "Успішне встановлення ПЗ (MsiInstaller)"),
                        EventIdEntry::new(11724, "Успішне видалення ПЗ (MsiInstaller)"),
                    ],
                },
                LogConfig {
                    name: "Security".to_string(),
                    display_name: Some("Безпека (Security — потрібні права адмін.)".to_string()),
                    enabled: false,
                    event_ids: vec![
                        EventIdEntry::new(4624, "Успішний вхід в обліковий запис"),
                        EventIdEntry::new(4625, "Невдала спроба входу в обліковий запис"),
                        EventIdEntry::new(4634, "Вихід з облікового запису"),
                        EventIdEntry::new(4672, "Призначено спеціальні привілеї новому входу"),
                        EventIdEntry::new(4720, "Створено обліковий запис користувача"),
                        EventIdEntry::new(1102, "Очищено журнал аудиту безпеки"),
                    ],
                },
                LogConfig {
                    name: "Microsoft-Windows-Windows Defender/Operational".to_string(),
                    display_name: Some("Windows Defender".to_string()),
                    enabled: true,
                    event_ids: vec![
                        EventIdEntry::new(1000, "Запуск антивірусного сканування"),
                        EventIdEntry::new(1001, "Завершення антивірусного сканування"),
                        EventIdEntry::new(1116, "Виявлено шкідливе ПЗ або потенційну загрозу"),
                        EventIdEntry::new(1117, "Виконано захисну дію над загрозою"),
                        EventIdEntry::new(5001, "Захист у реальному часі вимкнено"),
                    ],
                },
                LogConfig {
                    name: "Microsoft-Windows-PowerShell/Operational".to_string(),
                    display_name: Some("PowerShell Operational".to_string()),
                    enabled: true,
                    event_ids: vec![
                        EventIdEntry::new(4103, "Логування виконання модулів PowerShell"),
                        EventIdEntry::new(4104, "Логування виконання блоків скриптів PowerShell"),
                    ],
                },
            ],
        }
    }
}

impl AppConfig {
    pub fn normalized(mut self) -> Self {
        if self.max_events_per_log == 0 {
            self.query_limit_mode = QueryLimitMode::All;
            self.max_events_per_log = default_max_events();
        } else {
            self.max_events_per_log = self.max_events_per_log.clamp(10, 500_000);
        }
        if self.date_from.trim().is_empty() {
            self.date_from = default_date_from();
        }
        if self.date_to.trim().is_empty() {
            self.date_to = default_date_to();
        }
        self.window = self.window.sanitized();
        for log in &mut self.logs {
            log.name = log.name.trim().to_string();
            let mut seen = HashSet::new();
            log.event_ids.retain(|entry| seen.insert(entry.id));
        }
        self.logs.retain(|l| !l.name.is_empty());
        self
    }

    pub fn effective_max_events(&self) -> Option<usize> {
        match self.query_limit_mode {
            QueryLimitMode::Count => Some(self.max_events_per_log.clamp(10, 500_000)),
            QueryLimitMode::Today
            | QueryLimitMode::Week
            | QueryLimitMode::DateRange
            | QueryLimitMode::All => None,
        }
    }

    pub fn limit_label_uk(&self) -> String {
        match self.query_limit_mode {
            QueryLimitMode::Count => self.max_events_per_log.to_string(),
            QueryLimitMode::Today => "Сьогодні".to_string(),
            QueryLimitMode::Week => "Тиждень".to_string(),
            QueryLimitMode::DateRange => "За період".to_string(),
            QueryLimitMode::All => "Всі".to_string(),
        }
    }

    pub fn find_event_name(&self, channel: &str, event_id: u32) -> Option<&str> {
        self.logs
            .iter()
            .find(|l| l.name.eq_ignore_ascii_case(channel))
            .and_then(|l| l.event_name(event_id))
    }
}

/// Шаблон коду події (окремий код або діапазон, наприклад `7030-7045`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EventIdPattern {
    Single(u32),
    Range(u32, u32),
}

impl EventIdPattern {
    pub fn matches(&self, id: u32) -> bool {
        match *self {
            Self::Single(v) => id == v,
            Self::Range(a, b) => id >= a && id <= b,
        }
    }

    pub fn to_xpath_clause(&self) -> String {
        match *self {
            Self::Single(v) => format!("EventID={v}"),
            Self::Range(a, b) => format!("(EventID>={a} and EventID<={b})"),
        }
    }

    pub fn display(&self) -> String {
        match *self {
            Self::Single(v) => v.to_string(),
            Self::Range(a, b) => format!("{a}-{b}"),
        }
    }

    /// Розгортає діапазон до списку окремих кодів (з обмеженням на кількість для безпечного збереження).
    pub fn expand_limited(&self, max_expand: usize) -> Vec<u32> {
        match *self {
            Self::Single(v) => vec![v],
            Self::Range(a, b) => (a..=b).take(max_expand).collect(),
        }
    }
}

/// Парсить введені користувачем коди подій, розділені комами, пробілами або `;`,
/// із підтримкою діапазонів `1000-1010` чи `1000..1010`.
pub fn parse_custom_event_ids(input: &str) -> Result<Vec<EventIdPattern>, String> {
    let mut result = Vec::new();
    let mut seen = HashSet::new();

    for raw_token in input.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
        let token = raw_token.trim();
        if token.is_empty() {
            continue;
        }

        let range_parts: Option<(&str, &str)> = if let Some((a, b)) = token.split_once("..") {
            Some((a.trim(), b.trim()))
        } else if let Some((a, b)) = token.split_once('-') {
            Some((a.trim(), b.trim()))
        } else {
            None
        };

        let pattern = if let Some((a_str, b_str)) = range_parts {
            let a: u32 = a_str
                .parse()
                .map_err(|_| format!("Некоректний початок діапазону: '{token}'"))?;
            let b: u32 = b_str
                .parse()
                .map_err(|_| format!("Некоректний кінець діапазону: '{token}'"))?;
            let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
            if lo == hi {
                EventIdPattern::Single(lo)
            } else {
                EventIdPattern::Range(lo, hi)
            }
        } else {
            let id: u32 = token
                .parse()
                .map_err(|_| format!("Некоректний код події: '{token}' (очікується ціле число)"))?;
            EventIdPattern::Single(id)
        };

        if seen.insert(pattern) {
            result.push(pattern);
        }
    }

    Ok(result)
}

/// Шлях до `config.json` поруч із `EventViewer.exe` (або в поточній теці, якщо exe-шлях недоступний).
pub fn default_config_path() -> PathBuf {
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(dir) = exe_path.parent() {
            let candidate = dir.join("config.json");
            if candidate.exists() {
                return candidate;
            }
            // Під час розробки (target\debug або target\release) перевіряємо також поточну робочу теку
            if let Ok(cwd) = std::env::current_dir() {
                let cwd_candidate = cwd.join("config.json");
                if cwd_candidate.exists() {
                    return cwd_candidate;
                }
            }
            return candidate;
        }
    }
    PathBuf::from("config.json")
}

/// Завантажує `config.json`. Якщо файл відсутній — створює стандартний `config.json`.
/// Повертає `(AppConfig, was_created)`.
pub fn load_or_create_config(path: &Path) -> Result<(AppConfig, bool), String> {
    if path.exists() {
        let config = load_config(path)?;
        Ok((config, false))
    } else {
        let default_cfg = AppConfig::default();
        if let Err(err) = save_config(path, &default_cfg) {
            // Якщо директорія тільки для читання, все одно повертаємо конфігурацію в пам'яті
            return Err(format!(
                "Не вдалося створити стандартний {}: {err}",
                path.display()
            ));
        }
        Ok((default_cfg, true))
    }
}

pub fn load_config(path: &Path) -> Result<AppConfig, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Не вдалося прочитати '{}': {e}", path.display()))?;
    // Знімаємо UTF-8 BOM за потреби (часто додається Блокнотом Windows)
    let content = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let parsed: AppConfig = serde_json::from_str(content)
        .map_err(|e| format!("Помилка формату JSON у '{}': {e}", path.display()))?;
    Ok(parsed.normalized())
}

pub fn save_config(path: &Path, config: &AppConfig) -> Result<(), String> {
    let json = serde_json::to_string_pretty(config)
        .map_err(|e| format!("Помилка серіалізації JSON: {e}"))?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Не вдалося створити директорію '{}': {e}", parent.display()))?;
        }
    }
    fs::write(path, json)
        .map_err(|e| format!("Не вдалося записати '{}': {e}", path.display()))
}

/// Оновлює лише секцію `"window"` у файлі `config.json` на диску (не затираючи тимчасові
/// незбережені зміни користувача в інших полях). Якщо файл відсутній — зберігає `fallback_config`.
pub fn save_window_state_only(
    path: &Path,
    window: &WindowState,
    fallback_config: &AppConfig,
) -> Result<(), String> {
    let sanitized = window.clone().sanitized();
    let mut cfg = load_config(path).unwrap_or_else(|_| fallback_config.clone());
    cfg.window = sanitized;
    save_config(path, &cfg)
}

/// Оновлює лише параметри вибірки («Ліміт/журнал»: режим, ліміт, дати періоду) у `config.json`,
/// не затираючи інші незбережені тимчасові зміни користувача.
pub fn save_limit_settings_only(path: &Path, source: &AppConfig) -> Result<(), String> {
    let mut cfg = load_config(path).unwrap_or_else(|_| source.clone());
    cfg.query_limit_mode = source.query_limit_mode;
    cfg.max_events_per_log = source.max_events_per_log.clamp(10, 500_000);
    cfg.date_from = source.date_from.clone();
    cfg.date_to = source.date_to.clone();
    save_config(path, &cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mixed_event_id_formats() {
        let json = r#"{
            "max_events_per_log": 250,
            "logs": [
                {
                    "name": "System",
                    "event_ids": [
                        41,
                        { "id": 6005, "name": "Старт служби журналу" },
                        { "id": 6006, "description": "Зупинка служби" }
                    ]
                }
            ]
        }"#;

        let cfg: AppConfig = serde_json::from_str(json).expect("valid config");
        assert_eq!(cfg.max_events_per_log, 250);
        assert!(!cfg.dark_mode);
        assert_eq!(cfg.logs.len(), 1);
        assert!(cfg.logs[0].enabled);
        assert_eq!(cfg.logs[0].event_ids.len(), 3);
        assert_eq!(cfg.logs[0].event_ids[0], EventIdEntry::new(41, ""));
        assert_eq!(
            cfg.logs[0].event_ids[1],
            EventIdEntry::new(6005, "Старт служби журналу")
        );
        assert_eq!(
            cfg.logs[0].event_ids[2],
            EventIdEntry::new(6006, "Зупинка служби")
        );
    }

    #[test]
    fn parses_custom_event_ids_and_ranges() {
        let parsed = parse_custom_event_ids("4624, 4625; 7030-7035 100..102 4624").unwrap();
        assert_eq!(
            parsed,
            vec![
                EventIdPattern::Single(4624),
                EventIdPattern::Single(4625),
                EventIdPattern::Range(7030, 7035),
                EventIdPattern::Range(100, 102),
            ]
        );
        assert!(parsed[2].matches(7033));
        assert!(!parsed[2].matches(7036));
        assert_eq!(
            parsed[2].to_xpath_clause(),
            "(EventID>=7030 and EventID<=7035)"
        );
    }

    #[test]
    fn rejects_invalid_custom_event_id() {
        let err = parse_custom_event_ids("100, abc").unwrap_err();
        assert!(err.contains("abc"));
    }

    #[test]
    fn sanitizes_window_state_and_rejects_minimized_coords() {
        let bad = WindowState {
            x: Some(-32000.0),
            y: Some(-32000.0),
            width: 300.0,
            height: 200.0,
            maximized: true,
            fullscreen: false,
        }
        .sanitized();
        assert_eq!(bad.x, None);
        assert_eq!(bad.y, None);
        assert_eq!(bad.width, 920.0);
        assert_eq!(bad.height, 600.0);
        assert!(bad.maximized);

        let good = WindowState {
            x: Some(120.4),
            y: Some(85.6),
            width: 1500.2,
            height: 900.8,
            maximized: false,
            fullscreen: true,
        }
        .sanitized();
        assert_eq!(good.x, Some(120.0));
        assert_eq!(good.y, Some(86.0));
        assert_eq!(good.width, 1500.0);
        assert_eq!(good.height, 901.0);
        assert!(good.fullscreen);
    }

    #[test]
    fn parses_ukrainian_and_iso_date_ranges() {
        let range = parse_date_range_local("01.12.2026", "31.12.2026").unwrap();
        assert!(range.start_utc_ms < range.end_utc_ms);
        assert!(range.start_iso_utc.ends_with('Z'));
        assert!(range.end_iso_utc.ends_with('Z'));

        let iso = parse_date_range_local("2026-12-01", "2026-12-31").unwrap();
        assert_eq!(range.start_utc_ms, iso.start_utc_ms);
        assert_eq!(range.end_utc_ms, iso.end_utc_ms);

        let rev = parse_date_range_local("31.12.2026", "01.12.2026");
        assert!(rev.is_err());

        let bad = parse_date_range_local("99.99.2026", "31.12.2026");
        assert!(bad.is_err());

        let today = today_date_range_local();
        assert!(today.start_utc_ms < today.end_utc_ms);

        let week = week_date_range_local();
        assert!(week.start_utc_ms < today.start_utc_ms);
        assert_eq!(week.end_utc_ms, today.end_utc_ms);
    }
}
