use crate::config::{
    AppConfig, DateRangeFilter, EventIdEntry, EventIdPattern, LogConfig, QueryLimitMode,
    WindowState, default_config_path, load_config, load_or_create_config, parse_custom_event_ids,
    parse_date_range_local, save_config, save_limit_settings_only, save_window_state_only,
    today_date_range_local, week_date_range_local,
};
use crate::elevation::{ElevationHandoffState, SavedLogFilter, relaunch_elevated};
use crate::event_log::{
    EventLevel, EventRecord, LogQuerySpec, LogWarning, QueryResult, enumerate_local_channels,
    find_access_denied_channels, query_logs,
};
use crate::html_export::{ExportMetadata, save_html_report};
use chrono::{Local, Utc};
use eframe::egui;
use egui_extras::{Column, TableBuilder};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread;

#[derive(Debug, Clone)]
struct LogFilterState {
    selected_config_ids: HashSet<u32>,
    custom_ids_input: String,
    parsed_custom_ids: Vec<EventIdPattern>,
    custom_ids_error: Option<String>,
    use_custom_ids: bool,
}

impl LogFilterState {
    fn from_log_config(log: &LogConfig) -> Self {
        Self {
            selected_config_ids: log.event_ids.iter().map(|e| e.id).collect(),
            custom_ids_input: String::new(),
            parsed_custom_ids: Vec::new(),
            custom_ids_error: None,
            use_custom_ids: true,
        }
    }

    fn sync_with_log_config(&mut self, log: &LogConfig, select_new_ids: bool) {
        let valid_ids: HashSet<u32> = log.event_ids.iter().map(|e| e.id).collect();
        self.selected_config_ids.retain(|id| valid_ids.contains(id));
        if select_new_ids {
            for id in valid_ids {
                self.selected_config_ids.insert(id);
            }
        }
    }

    fn reparse_custom(&mut self) {
        match parse_custom_event_ids(&self.custom_ids_input) {
            Ok(patterns) => {
                self.parsed_custom_ids = patterns;
                self.custom_ids_error = None;
            }
            Err(err) => {
                self.parsed_custom_ids.clear();
                self.custom_ids_error = Some(err);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TimeFilter {
    All,
    LastHour,
    Last24Hours,
    Last7Days,
    Last30Days,
}

impl TimeFilter {
    fn label(&self) -> &'static str {
        match self {
            Self::All => "Весь час",
            Self::LastHour => "Остання година",
            Self::Last24Hours => "Останні 24 год",
            Self::Last7Days => "Останні 7 днів",
            Self::Last30Days => "Останні 30 днів",
        }
    }

    fn cutoff_utc_ms(&self) -> Option<i64> {
        let now_ms = Utc::now().timestamp_millis();
        match self {
            Self::All => None,
            Self::LastHour => Some(now_ms - 3_600_000),
            Self::Last24Hours => Some(now_ms - 86_400_000),
            Self::Last7Days => Some(now_ms - 7 * 86_400_000),
            Self::Last30Days => Some(now_ms - 30 * 86_400_000),
        }
    }

    fn to_idx(&self) -> u8 {
        match self {
            Self::All => 0,
            Self::LastHour => 1,
            Self::Last24Hours => 2,
            Self::Last7Days => 3,
            Self::Last30Days => 4,
        }
    }

    fn from_idx(idx: u8) -> Self {
        match idx {
            1 => Self::LastHour,
            2 => Self::Last24Hours,
            3 => Self::Last7Days,
            4 => Self::Last30Days,
            _ => Self::All,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SortColumn {
    Time,
    Level,
    Channel,
    EventId,
    Provider,
    Message,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DetailTab {
    Details,
    RawXml,
}

pub struct EventViewerApp {
    config: AppConfig,
    config_path: PathBuf,
    log_filters: HashMap<String, LogFilterState>,

    // Додаткові (власні) коди для режиму "Усі активні журнали"
    global_custom_ids_input: String,
    global_custom_ids: Vec<EventIdPattern>,
    global_custom_ids_error: Option<String>,
    use_global_custom_ids: bool,

    // Поточний обраний журнал у лівій панелі (None = усі активні)
    selected_log_name: Option<String>,
    query_needs_refresh: bool,

    // Завантажені події та асинхронний запит
    events: Vec<EventRecord>,
    warnings: Vec<LogWarning>,
    per_channel_counts: HashMap<String, usize>,
    last_elapsed_ms: Option<u128>,
    is_loading: bool,
    cancel_flag: Option<Arc<AtomicBool>>,
    query_rx: Option<Receiver<QueryResult>>,

    // Фільтри таблиці та сортування
    search_query: String,
    show_critical: bool,
    show_error: bool,
    show_warning: bool,
    show_info: bool,
    show_verbose: bool,
    time_filter: TimeFilter,
    sort_column: SortColumn,
    sort_ascending: bool,

    // Обрана подія для нижньої панелі деталей
    selected_event_key: Option<(String, u64)>,
    detail_tab: DetailTab,

    // Вікно налаштувань (вибір локальних журналів ПК + коди подій (код, назва))
    show_settings_window: bool,
    settings_draft: AppConfig,
    settings_selected_log_idx: Option<usize>,
    settings_new_event_id: String,
    settings_new_event_name: String,
    settings_manual_channel: String,
    settings_channel_search: String,
    settings_hide_added_channels: bool,
    settings_feedback: Option<(bool, String)>,

    // Перелік реальних журналів Windows локального комп'ютера
    local_channels: Vec<String>,
    local_channels_loaded: bool,
    local_channels_loading: bool,
    local_channels_error: Option<String>,
    local_channels_rx: Option<Receiver<Result<Vec<String>, String>>>,

    // Оформлення та статус
    dark_mode: bool,
    is_elevated: bool,
    last_saved_window: WindowState,
    status_message: String,
    status_is_error: bool,
    last_exported_html: Option<PathBuf>,
    computer_name: String,
}

fn apply_theme(ctx: &egui::Context, dark_mode: bool) {
    ctx.set_visuals(if dark_mode {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    });
}

impl EventViewerApp {
    pub fn new(
        ctx: &egui::Context,
        handoff: Option<ElevationHandoffState>,
        is_elevated: bool,
    ) -> Self {
        let computer_name = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "LocalPC".to_string());

        let mut app = if let Some(h) = handoff {
            let config = h.config.normalized();
            let mut log_filters = HashMap::new();
            for log in &config.logs {
                let mut st = LogFilterState::from_log_config(log);
                if let Some(saved) = h.log_filters.get(&log.name) {
                    st.selected_config_ids = saved.selected_config_ids.iter().copied().collect();
                    st.custom_ids_input = saved.custom_ids_input.clone();
                    st.use_custom_ids = saved.use_custom_ids;
                    st.reparse_custom();
                }
                log_filters.insert(log.name.clone(), st);
            }

            let (global_custom_ids, global_custom_ids_error) =
                match parse_custom_event_ids(&h.global_custom_ids_input) {
                    Ok(p) => (p, None),
                    Err(e) => (Vec::new(), Some(e)),
                };

            let dark_mode = h.dark_mode;
            let last_saved_window = config.window.clone().sanitized();
            let settings_draft = config.clone();
            let settings_selected_log_idx = if config.logs.is_empty() { None } else { Some(0) };

            Self {
                config,
                config_path: h.config_path,
                log_filters,
                global_custom_ids_input: h.global_custom_ids_input,
                global_custom_ids,
                global_custom_ids_error,
                use_global_custom_ids: h.use_global_custom_ids,
                selected_log_name: h.selected_log_name,
                query_needs_refresh: false,
                events: Vec::new(),
                warnings: Vec::new(),
                per_channel_counts: HashMap::new(),
                last_elapsed_ms: None,
                is_loading: false,
                cancel_flag: None,
                query_rx: None,
                search_query: h.search_query,
                show_critical: h.show_critical,
                show_error: h.show_error,
                show_warning: h.show_warning,
                show_info: h.show_info,
                show_verbose: h.show_verbose,
                time_filter: TimeFilter::from_idx(h.time_filter_idx),
                sort_column: SortColumn::Time,
                sort_ascending: false,
                selected_event_key: None,
                detail_tab: DetailTab::Details,
                show_settings_window: false,
                settings_draft,
                settings_selected_log_idx,
                settings_new_event_id: String::new(),
                settings_new_event_name: String::new(),
                settings_manual_channel: String::new(),
                settings_channel_search: String::new(),
                settings_hide_added_channels: false,
                settings_feedback: None,
                local_channels: Vec::new(),
                local_channels_loaded: false,
                local_channels_loading: false,
                local_channels_error: None,
                local_channels_rx: None,
                dark_mode,
                is_elevated,
                last_saved_window,
                status_message: "Запущено з правами адміністратора. Завантаження вибраних журналів..."
                    .to_string(),
                status_is_error: false,
                last_exported_html: None,
                computer_name,
            }
        } else {
            let config_path = default_config_path();
            let (config, status_message, status_is_error) = match load_or_create_config(&config_path)
            {
                Ok((cfg, true)) => (
                    cfg,
                    format!(
                        "Створено стандартний конфігураційний файл: {}",
                        config_path.display()
                    ),
                    false,
                ),
                Ok((cfg, false)) => (
                    cfg,
                    format!("Завантажено конфігурацію: {}", config_path.display()),
                    false,
                ),
                Err(err) => (AppConfig::default(), err, true),
            };

            let mut log_filters = HashMap::new();
            for log in &config.logs {
                log_filters.insert(log.name.clone(), LogFilterState::from_log_config(log));
            }

            let dark_mode = config.dark_mode;
            let last_saved_window = config.window.clone().sanitized();
            let settings_draft = config.clone();
            let settings_selected_log_idx = if config.logs.is_empty() { None } else { Some(0) };

            Self {
                config,
                config_path,
                log_filters,
                global_custom_ids_input: String::new(),
                global_custom_ids: Vec::new(),
                global_custom_ids_error: None,
                use_global_custom_ids: true,
                selected_log_name: None,
                query_needs_refresh: false,
                events: Vec::new(),
                warnings: Vec::new(),
                per_channel_counts: HashMap::new(),
                last_elapsed_ms: None,
                is_loading: false,
                cancel_flag: None,
                query_rx: None,
                search_query: String::new(),
                show_critical: true,
                show_error: true,
                show_warning: true,
                show_info: true,
                show_verbose: true,
                time_filter: TimeFilter::All,
                sort_column: SortColumn::Time,
                sort_ascending: false,
                selected_event_key: None,
                detail_tab: DetailTab::Details,
                show_settings_window: false,
                settings_draft,
                settings_selected_log_idx,
                settings_new_event_id: String::new(),
                settings_new_event_name: String::new(),
                settings_manual_channel: String::new(),
                settings_channel_search: String::new(),
                settings_hide_added_channels: false,
                settings_feedback: None,
                local_channels: Vec::new(),
                local_channels_loaded: false,
                local_channels_loading: false,
                local_channels_error: None,
                local_channels_rx: None,
                dark_mode,
                is_elevated,
                last_saved_window,
                status_message,
                status_is_error,
                last_exported_html: None,
                computer_name,
            }
        };

        apply_theme(ctx, app.dark_mode);
        app.start_query(ctx, false);
        app
    }

    fn snapshot_handoff_state(&self) -> ElevationHandoffState {
        let mut filters = HashMap::new();
        for (name, st) in &self.log_filters {
            let mut ids: Vec<u32> = st.selected_config_ids.iter().copied().collect();
            ids.sort_unstable();
            filters.insert(
                name.clone(),
                SavedLogFilter {
                    selected_config_ids: ids,
                    custom_ids_input: st.custom_ids_input.clone(),
                    use_custom_ids: st.use_custom_ids,
                },
            );
        }

        let mut cfg = self.config.clone();
        cfg.dark_mode = self.dark_mode;

        ElevationHandoffState {
            config_path: self.config_path.clone(),
            config: cfg,
            selected_log_name: self.selected_log_name.clone(),
            log_filters: filters,
            global_custom_ids_input: self.global_custom_ids_input.clone(),
            use_global_custom_ids: self.use_global_custom_ids,
            search_query: self.search_query.clone(),
            show_critical: self.show_critical,
            show_error: self.show_error,
            show_warning: self.show_warning,
            show_info: self.show_info,
            show_verbose: self.show_verbose,
            time_filter_idx: self.time_filter.to_idx(),
            dark_mode: self.dark_mode,
        }
    }

    fn request_uac_elevation(&mut self, ctx: &egui::Context, denied_channels: &[String]) -> bool {
        self.persist_window_state_if_changed();
        let state = self.snapshot_handoff_state();
        match relaunch_elevated(&state) {
            Ok(()) => {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                true
            }
            Err(err) => {
                if denied_channels.is_empty() {
                    self.status_message = err;
                } else {
                    self.status_message = format!(
                        "{} (потрібні права для: {})",
                        err,
                        denied_channels.join(", ")
                    );
                }
                self.status_is_error = true;
                false
            }
        }
    }

    fn update_window_state_from_viewport(&mut self, ui: &egui::Ui) {
        // Підтримка F11 для повноекранного режиму
        if ui.input(|i| i.key_pressed(egui::Key::F11)) {
            let next_fs = !self.config.window.fullscreen;
            self.config.window.fullscreen = next_fs;
            ui.ctx()
                .send_viewport_cmd(egui::ViewportCommand::Fullscreen(next_fs));
        }

        let vp = ui.input(|i| i.viewport().clone());
        let is_minimized = vp.minimized.unwrap_or(false);

        if !is_minimized {
            if let Some(max) = vp.maximized {
                self.config.window.maximized = max;
            }
            if let Some(fs) = vp.fullscreen {
                self.config.window.fullscreen = fs;
            }

            // Зберігаємо звичайну (не розгорнуту) позицію та розмір вікна, щоб при виході
            // з розгорнутого стану вікно поверталось у попереднє нормальне положення.
            if !self.config.window.maximized && !self.config.window.fullscreen {
                if let Some(outer) = vp.outer_rect {
                    if outer.min.x.is_finite()
                        && outer.min.y.is_finite()
                        && (-10_000.0..=20_000.0).contains(&outer.min.x)
                        && (-10_000.0..=20_000.0).contains(&outer.min.y)
                    {
                        self.config.window.x = Some(outer.min.x.round());
                        self.config.window.y = Some(outer.min.y.round());
                    }
                }
                if let Some(inner) = vp.inner_rect {
                    if inner.width().is_finite()
                        && inner.height().is_finite()
                        && inner.width() >= 200.0
                        && inner.height() >= 200.0
                    {
                        self.config.window.width = inner.width().round().clamp(920.0, 16_000.0);
                        self.config.window.height = inner.height().round().clamp(600.0, 10_000.0);
                    }
                }
            }
        }

        if vp.close_requested() {
            self.persist_window_state_if_changed();
        }
    }

    fn persist_window_state_if_changed(&mut self) {
        let current = self.config.window.clone().sanitized();
        self.config.window = current.clone();
        if current != self.last_saved_window {
            if save_window_state_only(&self.config_path, &current, &self.config).is_ok() {
                self.last_saved_window = current;
            }
        }
    }

    fn ensure_log_filters_synced(&mut self, select_all_for_new: bool) {
        let active_names: HashSet<String> = self.config.logs.iter().map(|l| l.name.clone()).collect();
        self.log_filters.retain(|k, _| active_names.contains(k));
        for log in &self.config.logs {
            self.log_filters
                .entry(log.name.clone())
                .and_modify(|st| st.sync_with_log_config(log, select_all_for_new))
                .or_insert_with(|| LogFilterState::from_log_config(log));
        }
        if let Some(sel) = &self.selected_log_name {
            if !active_names.contains(sel) {
                self.selected_log_name = None;
            }
        }
    }

    fn start_local_channels_scan(&mut self, ctx: &egui::Context) {
        if self.local_channels_loading {
            return;
        }
        self.local_channels_loading = true;
        self.local_channels_error = None;

        let (tx, rx) = mpsc::channel();
        self.local_channels_rx = Some(rx);
        let ctx_clone = ctx.clone();

        thread::spawn(move || {
            let res = enumerate_local_channels();
            let _ = tx.send(res);
            ctx_clone.request_repaint();
        });
    }

    fn open_settings_window(&mut self, ctx: &egui::Context) {
        self.settings_draft = self.config.clone();
        self.settings_selected_log_idx = self
            .selected_log_name
            .as_ref()
            .and_then(|sel| self.settings_draft.logs.iter().position(|l| &l.name == sel))
            .or_else(|| {
                if self.settings_draft.logs.is_empty() {
                    None
                } else {
                    Some(0)
                }
            });
        self.settings_new_event_id.clear();
        self.settings_new_event_name.clear();
        self.settings_manual_channel.clear();
        self.settings_feedback = None;
        self.show_settings_window = true;

        if !self.local_channels_loaded && !self.local_channels_loading {
            self.start_local_channels_scan(ctx);
        }
    }

    fn build_query_specs(&self, date_range: Option<DateRangeFilter>) -> Vec<LogQuerySpec> {
        let mut specs = Vec::new();
        for log in &self.config.logs {
            if !log.enabled {
                continue;
            }

            let state = self.log_filters.get(&log.name);
            let mut patterns: Vec<EventIdPattern> = Vec::new();
            let mut seen: HashSet<EventIdPattern> = HashSet::new();

            if let Some(st) = state {
                for entry in &log.event_ids {
                    if st.selected_config_ids.contains(&entry.id) {
                        let p = EventIdPattern::Single(entry.id);
                        if seen.insert(p) {
                            patterns.push(p);
                        }
                    }
                }
                if st.use_custom_ids {
                    for &p in &st.parsed_custom_ids {
                        if seen.insert(p) {
                            patterns.push(p);
                        }
                    }
                }
            } else {
                for entry in &log.event_ids {
                    let p = EventIdPattern::Single(entry.id);
                    if seen.insert(p) {
                        patterns.push(p);
                    }
                }
            }

            if self.use_global_custom_ids {
                for &p in &self.global_custom_ids {
                    if seen.insert(p) {
                        patterns.push(p);
                    }
                }
            }

            // Якщо в config.json для цього журналу задані коди, але користувач зняв усі галочки
            // і не ввів жодних власних кодів — пропускаємо запит для цього журналу.
            if !log.event_ids.is_empty() && patterns.is_empty() {
                continue;
            }

            specs.push(LogQuerySpec {
                channel: log.name.clone(),
                patterns,
                max_events: self.config.effective_max_events(),
                date_range: date_range.clone(),
            });
        }
        specs
    }

    fn start_query(&mut self, ctx: &egui::Context, allow_uac_elevation: bool) {
        if let Some(prev_cancel) = &self.cancel_flag {
            prev_cancel.store(true, Ordering::Relaxed);
        }

        let date_range = match self.config.query_limit_mode {
            QueryLimitMode::Today => {
                self.time_filter = TimeFilter::All;
                Some(today_date_range_local())
            }
            QueryLimitMode::Week => {
                self.time_filter = TimeFilter::All;
                Some(week_date_range_local())
            }
            QueryLimitMode::DateRange => {
                match parse_date_range_local(&self.config.date_from, &self.config.date_to) {
                    Ok(range) => {
                        self.time_filter = TimeFilter::All;
                        let _ = save_limit_settings_only(&self.config_path, &self.config);
                        Some(range)
                    }
                    Err(err) => {
                        self.is_loading = false;
                        self.status_message = err;
                        self.status_is_error = true;
                        return;
                    }
                }
            }
            QueryLimitMode::Count | QueryLimitMode::All => None,
        };

        let specs = self.build_query_specs(date_range);
        self.query_needs_refresh = false;

        if specs.is_empty() {
            self.events.clear();
            self.warnings.clear();
            self.per_channel_counts.clear();
            self.is_loading = false;
            self.status_message =
                "Немає активних журналів або вибраних кодів подій для завантаження.".to_string();
            self.status_is_error = false;
            return;
        }

        // Якщо користувач вибрав хоча б один журнал, для якого потрібні права адміністратора,
        // і поточний процес не підвищений — запитуємо UAC та перезапускаємося з тими ж вибраними журналами.
        let mut uac_cancelled_notice: Option<String> = None;
        if allow_uac_elevation && !self.is_elevated {
            let denied = find_access_denied_channels(&specs);
            if !denied.is_empty() {
                if self.request_uac_elevation(ctx, &denied) {
                    return;
                }
                uac_cancelled_notice = Some(self.status_message.clone());
            }
        }

        let cancel = Arc::new(AtomicBool::new(false));
        self.cancel_flag = Some(Arc::clone(&cancel));
        self.is_loading = true;
        if let Some(notice) = uac_cancelled_notice {
            self.status_message = notice;
            self.status_is_error = true;
        } else {
            self.status_message = match self.config.query_limit_mode {
                QueryLimitMode::All => {
                    format!("Читання всіх подій із журналів Windows ({} шт.)...", specs.len())
                }
                QueryLimitMode::Today => {
                    format!("Читання подій за сьогодні ({} шт.)...", specs.len())
                }
                QueryLimitMode::Week => {
                    format!("Читання подій за тиждень ({} шт.)...", specs.len())
                }
                QueryLimitMode::DateRange => format!(
                    "Читання подій за період з {} по {} ({} шт.)...",
                    self.config.date_from.trim(),
                    self.config.date_to.trim(),
                    specs.len()
                ),
                QueryLimitMode::Count => {
                    format!("Читання журналів Windows ({} шт.)...", specs.len())
                }
            };
            self.status_is_error = false;
        }

        let (tx, rx) = mpsc::channel();
        self.query_rx = Some(rx);
        let ctx_clone = ctx.clone();

        thread::spawn(move || {
            let res = query_logs(&specs, &cancel);
            let _ = tx.send(res);
            ctx_clone.request_repaint();
        });
    }

    fn poll_background_tasks(&mut self) {
        if let Some(rx) = &self.query_rx {
            if let Ok(result) = rx.try_recv() {
                self.query_rx = None;
                self.is_loading = false;
                if !result.cancelled {
                    let count = result.events.len();
                    let warn_count = result.warnings.len();
                    self.events = result.events;
                    self.warnings = result.warnings;
                    self.per_channel_counts = result.per_channel_counts;
                    self.last_elapsed_ms = Some(result.elapsed_ms);

                    if warn_count > 0 {
                        self.status_message = format!(
                            "Завантажено {} подій за {} мс (попереджень: {}).",
                            count, result.elapsed_ms, warn_count
                        );
                        self.status_is_error = false;
                    } else {
                        self.status_message = format!(
                            "Завантажено {} подій за {} мс.",
                            count, result.elapsed_ms
                        );
                        self.status_is_error = false;
                    }
                }
            }
        }

        if let Some(rx) = &self.local_channels_rx {
            if let Ok(res) = rx.try_recv() {
                self.local_channels_rx = None;
                self.local_channels_loading = false;
                match res {
                    Ok(channels) => {
                        self.local_channels = channels;
                        self.local_channels_loaded = true;
                        self.local_channels_error = None;
                    }
                    Err(err) => {
                        self.local_channels_error = Some(err);
                    }
                }
            }
        }
    }

    fn event_matches_filters(&self, ev: &EventRecord, cutoff_ms: Option<i64>, search_lc: &str) -> bool {
        // 1. Фільтр за обраним журналом (якщо не "Усі активні")
        if let Some(sel_log) = &self.selected_log_name {
            if !ev.channel.eq_ignore_ascii_case(sel_log) {
                return false;
            }
        } else if let Some(log_cfg) = self
            .config
            .logs
            .iter()
            .find(|l| l.name.eq_ignore_ascii_case(&ev.channel))
        {
            if !log_cfg.enabled {
                return false;
            }
        }

        // 2. Фільтр за індивідуальним списком кодів журналу з config.json + власні коди
        if let Some(log_cfg) = self
            .config
            .logs
            .iter()
            .find(|l| l.name.eq_ignore_ascii_case(&ev.channel))
        {
            let st = self.log_filters.get(&log_cfg.name);
            let has_global = self.use_global_custom_ids && !self.global_custom_ids.is_empty();
            let has_per_log_custom =
                st.is_some_and(|s| s.use_custom_ids && !s.parsed_custom_ids.is_empty());
            let has_config_list = !log_cfg.event_ids.is_empty();

            if has_config_list || has_per_log_custom || has_global {
                let mut matched = false;
                if let Some(s) = st {
                    if s.selected_config_ids.contains(&ev.event_id) {
                        matched = true;
                    }
                    if !matched && s.use_custom_ids {
                        matched = s.parsed_custom_ids.iter().any(|p| p.matches(ev.event_id));
                    }
                }
                if !matched && has_global {
                    matched = self.global_custom_ids.iter().any(|p| p.matches(ev.event_id));
                }
                if !matched {
                    return false;
                }
            }
        }

        // 3. Фільтр за рівнем важливості
        let level_ok = match ev.level {
            EventLevel::Critical => self.show_critical,
            EventLevel::Error => self.show_error,
            EventLevel::Warning => self.show_warning,
            EventLevel::Information => self.show_info,
            EventLevel::Verbose => self.show_verbose,
        };
        if !level_ok {
            return false;
        }

        // 4. Фільтр за часом
        if let Some(cutoff) = cutoff_ms {
            if ev.timestamp_utc_ms < cutoff {
                return false;
            }
        }

        // 5. Текстовий пошук
        if !search_lc.is_empty() {
            let id_str = ev.event_id.to_string();
            let cfg_name = self
                .config
                .find_event_name(&ev.channel, ev.event_id)
                .unwrap_or("");
            let matches_text = id_str.contains(search_lc)
                || ev.channel.to_lowercase().contains(search_lc)
                || ev.provider.to_lowercase().contains(search_lc)
                || ev.message.to_lowercase().contains(search_lc)
                || ev.computer.to_lowercase().contains(search_lc)
                || ev.time_local.to_lowercase().contains(search_lc)
                || cfg_name.to_lowercase().contains(search_lc)
                || ev.event_data.iter().any(|(k, v)| {
                    k.to_lowercase().contains(search_lc) || v.to_lowercase().contains(search_lc)
                });
            if !matches_text {
                return false;
            }
        }

        true
    }

    fn filtered_sorted_indices(&self) -> Vec<usize> {
        let cutoff = self.time_filter.cutoff_utc_ms();
        let search_lc = self.search_query.trim().to_lowercase();

        let mut indices: Vec<usize> = self
            .events
            .iter()
            .enumerate()
            .filter(|(_, ev)| self.event_matches_filters(ev, cutoff, &search_lc))
            .map(|(i, _)| i)
            .collect();

        indices.sort_by(|&a, &b| {
            let ea = &self.events[a];
            let eb = &self.events[b];
            let ord = match self.sort_column {
                SortColumn::Time => ea
                    .timestamp_utc_ms
                    .cmp(&eb.timestamp_utc_ms)
                    .then_with(|| ea.record_id.cmp(&eb.record_id)),
                SortColumn::Level => ea
                    .level
                    .cmp(&eb.level)
                    .then_with(|| ea.timestamp_utc_ms.cmp(&eb.timestamp_utc_ms)),
                SortColumn::Channel => ea
                    .channel
                    .to_ascii_lowercase()
                    .cmp(&eb.channel.to_ascii_lowercase()),
                SortColumn::EventId => ea
                    .event_id
                    .cmp(&eb.event_id)
                    .then_with(|| ea.timestamp_utc_ms.cmp(&eb.timestamp_utc_ms)),
                SortColumn::Provider => ea
                    .provider
                    .to_ascii_lowercase()
                    .cmp(&eb.provider.to_ascii_lowercase()),
                SortColumn::Message => ea
                    .message_preview
                    .to_lowercase()
                    .cmp(&eb.message_preview.to_lowercase()),
            };
            if self.sort_ascending {
                ord
            } else {
                ord.reverse()
            }
        });

        indices
    }

    fn build_active_filters_summary(&self) -> String {
        let mut parts = Vec::new();
        for log in &self.config.logs {
            if !log.enabled {
                continue;
            }
            if let Some(sel) = &self.selected_log_name {
                if !log.name.eq_ignore_ascii_case(sel) {
                    continue;
                }
            }
            let mut ids_str = Vec::new();
            if let Some(st) = self.log_filters.get(&log.name) {
                let mut cfg_ids: Vec<u32> = st.selected_config_ids.iter().copied().collect();
                cfg_ids.sort_unstable();
                for id in cfg_ids {
                    ids_str.push(id.to_string());
                }
                if st.use_custom_ids {
                    for p in &st.parsed_custom_ids {
                        ids_str.push(format!("{} (вручну)", p.display()));
                    }
                }
            }
            if self.use_global_custom_ids {
                for p in &self.global_custom_ids {
                    ids_str.push(format!("{} (заг.)", p.display()));
                }
            }
            let desc = if ids_str.is_empty() {
                "усі коди".to_string()
            } else {
                ids_str.join(", ")
            };
            parts.push(format!("{} [{}]", log.name, desc));
        }
        let limit_desc = match self.config.query_limit_mode {
            QueryLimitMode::Count => format!("Ліміт/журнал: {}", self.config.max_events_per_log),
            QueryLimitMode::Today => "Період: Сьогодні".to_string(),
            QueryLimitMode::Week => "Період: Тиждень".to_string(),
            QueryLimitMode::All => "Ліміт/журнал: Всі".to_string(),
            QueryLimitMode::DateRange => format!(
                "Період: з {} по {}",
                self.config.date_from.trim(),
                self.config.date_to.trim()
            ),
        };
        if parts.is_empty() {
            limit_desc
        } else {
            format!("{} | {limit_desc}", parts.join(" ; "))
        }
    }

    fn export_filtered_to_html(&mut self, visible_indices: &[usize]) {
        let default_name = format!(
            "EventViewer_Report_{}.html",
            Local::now().format("%Y%m%d_%H%M%S")
        );

        let chosen = rfd::FileDialog::new()
            .set_title("Експорт журналу подій у HTML")
            .set_file_name(&default_name)
            .add_filter("HTML-звіт (*.html)", &["html", "htm"])
            .add_filter("Усі файли (*.*)", &["*"])
            .save_file();

        let Some(mut path) = chosen else {
            return;
        };

        if path.extension().is_none() {
            path.set_extension("html");
        }

        let refs: Vec<&EventRecord> = visible_indices.iter().map(|&i| &self.events[i]).collect();
        let scope_label = self
            .selected_log_name
            .clone()
            .unwrap_or_else(|| "Усі активні журнали".to_string());

        let meta = ExportMetadata {
            computer_name: self.computer_name.clone(),
            config_path: self.config_path.display().to_string(),
            scope_label,
            active_filters_summary: self.build_active_filters_summary(),
            search_query: self.search_query.clone(),
            total_loaded: self.events.len(),
        };

        match save_html_report(&path, &refs, &self.config, &meta) {
            Ok(()) => {
                self.status_message = format!(
                    "Експортовано {} подій у HTML: {}",
                    refs.len(),
                    path.display()
                );
                self.status_is_error = false;
                self.last_exported_html = Some(path);
            }
            Err(err) => {
                self.status_message = err;
                self.status_is_error = true;
            }
        }
    }

    fn reload_config_from_path(&mut self, path: PathBuf, ctx: &egui::Context) {
        match load_config(&path) {
            Ok(cfg) => {
                self.config_path = path;
                self.dark_mode = cfg.dark_mode;
                apply_theme(ctx, self.dark_mode);
                self.config = cfg;
                self.log_filters.clear();
                for log in &self.config.logs {
                    self.log_filters
                        .insert(log.name.clone(), LogFilterState::from_log_config(log));
                }
                self.selected_log_name = None;
                self.status_message = format!(
                    "Конфігурацію перезавантажено: {}",
                    self.config_path.display()
                );
                self.status_is_error = false;
                self.start_query(ctx, false);
            }
            Err(err) => {
                self.status_message = err;
                self.status_is_error = true;
            }
        }
    }

    fn save_current_config_to_disk(&mut self) {
        match save_config(&self.config_path, &self.config) {
            Ok(()) => {
                self.status_message =
                    format!("Збережено конфігурацію у {}", self.config_path.display());
                self.status_is_error = false;
            }
            Err(err) => {
                self.status_message = err;
                self.status_is_error = true;
            }
        }
    }

    fn render_top_bar(&mut self, ui: &mut egui::Ui, visible_indices: &[usize]) {
        egui::Panel::top("top_toolbar").show(ui, |ui| {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.strong(egui::RichText::new("EventViewer").size(16.0));
                if self.is_elevated {
                    ui.colored_label(
                        if self.dark_mode {
                            egui::Color32::from_rgb(74, 222, 128)
                        } else {
                            egui::Color32::from_rgb(22, 130, 58)
                        },
                        egui::RichText::new("[Адміністратор]").small().strong(),
                    );
                }
                ui.separator();

                let refresh_btn = if self.query_needs_refresh && !self.is_loading {
                    egui::Button::new(
                        egui::RichText::new("Оновити події *")
                            .strong()
                            .color(egui::Color32::WHITE),
                    )
                    .fill(egui::Color32::from_rgb(15, 108, 189))
                } else {
                    egui::Button::new(if self.is_loading {
                        "Завантаження..."
                    } else {
                        "Оновити події"
                    })
                };

                if ui.add_enabled(!self.is_loading, refresh_btn).clicked() {
                    self.start_query(ui.ctx(), true);
                }

                if self.is_loading {
                    ui.spinner();
                    if ui.button("Скасувати").clicked() {
                        if let Some(flag) = &self.cancel_flag {
                            flag.store(true, Ordering::Relaxed);
                        }
                    }
                }

                ui.separator();

                if ui
                    .button("Налаштування")
                    .on_hover_text(
                        "Додати системні журнали з цього ПК та налаштувати коди подій (код, назва) для config.json",
                    )
                    .clicked()
                {
                    self.open_settings_window(ui.ctx());
                }

                if ui
                    .button("Експорт у HTML")
                    .on_hover_text("Зберегти відфільтровані події у самодостатній HTML-звіт")
                    .clicked()
                {
                    self.export_filtered_to_html(visible_indices);
                }

                ui.separator();

                ui.menu_button("config.json", |ui| {
                    if ui.button("Перезавантажити config.json").clicked() {
                        let p = self.config_path.clone();
                        self.reload_config_from_path(p, ui.ctx());
                        ui.close();
                    }
                    if ui.button("Відкрити інший config.json...").clicked() {
                        if let Some(path) = rfd::FileDialog::new()
                            .set_title("Відкрити файл конфігурації config.json")
                            .add_filter("JSON (*.json)", &["json"])
                            .pick_file()
                        {
                            self.reload_config_from_path(path, ui.ctx());
                        }
                        ui.close();
                    }
                    if ui.button("Зберегти поточний config.json").clicked() {
                        self.save_current_config_to_disk();
                        ui.close();
                    }
                    if ui.button("Зберегти config.json як...").clicked() {
                        if let Some(mut path) = rfd::FileDialog::new()
                            .set_title("Зберегти файл конфігурації")
                            .set_file_name("config.json")
                            .add_filter("JSON (*.json)", &["json"])
                            .save_file()
                        {
                            if path.extension().is_none() {
                                path.set_extension("json");
                            }
                            self.config_path = path;
                            self.save_current_config_to_disk();
                        }
                        ui.close();
                    }
                });

                ui.separator();

                ui.label("Ліміт/журнал:");
                let prev_limit = self.config.max_events_per_log;
                let prev_mode = self.config.query_limit_mode;
                let mut trigger_period_refresh = false;
                let combo_popup_height = ui
                    .input(|i| i.viewport().inner_rect)
                    .map(|r| (r.height() - 80.0).clamp(340.0, 520.0))
                    .unwrap_or(420.0);

                egui::ComboBox::from_id_salt("max_events_combo")
                    .width(106.0)
                    .height(combo_popup_height)
                    .selected_text(self.config.limit_label_uk())
                    .show_ui(ui, |ui| {
                        for val in [100usize, 250, 500, 1000, 2500, 5000] {
                            let selected = self.config.query_limit_mode == QueryLimitMode::Count
                                && self.config.max_events_per_log == val;
                            if ui.selectable_label(selected, val.to_string()).clicked() {
                                self.config.query_limit_mode = QueryLimitMode::Count;
                                self.config.max_events_per_log = val;
                            }
                        }
                        ui.separator();
                        if ui
                            .selectable_label(
                                self.config.query_limit_mode == QueryLimitMode::Today,
                                "Сьогодні",
                            )
                            .clicked()
                        {
                            self.config.query_limit_mode = QueryLimitMode::Today;
                        }
                        if ui
                            .selectable_label(
                                self.config.query_limit_mode == QueryLimitMode::Week,
                                "Тиждень",
                            )
                            .clicked()
                        {
                            self.config.query_limit_mode = QueryLimitMode::Week;
                        }
                        if ui
                            .selectable_label(
                                self.config.query_limit_mode == QueryLimitMode::DateRange,
                                "За період",
                            )
                            .clicked()
                        {
                            self.config.query_limit_mode = QueryLimitMode::DateRange;
                        }
                        ui.separator();
                        if ui
                            .selectable_label(
                                self.config.query_limit_mode == QueryLimitMode::All,
                                "Всі",
                            )
                            .clicked()
                        {
                            self.config.query_limit_mode = QueryLimitMode::All;
                        }
                    });

                if self.config.max_events_per_log != prev_limit
                    || self.config.query_limit_mode != prev_mode
                {
                    self.query_needs_refresh = true;
                    let _ = save_limit_settings_only(&self.config_path, &self.config);
                }

                if self.config.query_limit_mode == QueryLimitMode::DateRange {
                    ui.label("з:");
                    let from_resp = ui.add(
                        egui::TextEdit::singleline(&mut self.config.date_from)
                            .hint_text("01.12.2026")
                            .desired_width(86.0),
                    );
                    ui.label("по:");
                    let to_resp = ui.add(
                        egui::TextEdit::singleline(&mut self.config.date_to)
                            .hint_text("31.12.2026")
                            .desired_width(86.0),
                    );
                    if from_resp.changed() || to_resp.changed() {
                        self.query_needs_refresh = true;
                    }
                    let range_res =
                        parse_date_range_local(&self.config.date_from, &self.config.date_to);
                    if (from_resp.lost_focus() || to_resp.lost_focus()) && range_res.is_ok() {
                        let _ = save_limit_settings_only(&self.config_path, &self.config);
                    }
                    if (from_resp.lost_focus() || to_resp.lost_focus())
                        && ui.input(|i| i.key_pressed(egui::Key::Enter))
                    {
                        trigger_period_refresh = true;
                    }
                    if let Err(err) = range_res {
                        ui.colored_label(
                            egui::Color32::from_rgb(200, 40, 40),
                            egui::RichText::new("!").strong(),
                        )
                        .on_hover_text(err);
                    }
                }

                if trigger_period_refresh && !self.is_loading {
                    self.start_query(ui.ctx(), true);
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let theme_lbl = if self.dark_mode {
                        "Світла тема"
                    } else {
                        "Темна тема"
                    };
                    if ui.button(theme_lbl).clicked() {
                        self.dark_mode = !self.dark_mode;
                        self.config.dark_mode = self.dark_mode;
                        self.settings_draft.dark_mode = self.dark_mode;
                        apply_theme(ui.ctx(), self.dark_mode);
                        if save_config(&self.config_path, &self.config).is_ok() {
                            self.last_saved_window = self.config.window.clone().sanitized();
                        }
                    }
                });
            });
            ui.add_space(3.0);
        });
    }

    fn render_left_sidebar(&mut self, ui: &mut egui::Ui) {
        // Рахуємо кількість завантажених подій за (канал, event_id) для підказок біля чекбоксів
        let mut counts_by_log_and_id: HashMap<(String, u32), usize> = HashMap::new();
        for ev in &self.events {
            *counts_by_log_and_id
                .entry((ev.channel.to_ascii_lowercase(), ev.event_id))
                .or_insert(0) += 1;
        }

        let mut trigger_refresh = false;
        let mut open_settings = false;
        let mut save_custom_for_log: Option<String> = None;

        egui::Panel::left("left_sidebar")
            .resizable(true)
            .default_size(315.0)
            .min_size(250.0)
            .max_size(520.0)
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        // Секція 1: Системні журнали Windows із config.json
                        ui.horizontal(|ui| {
                            ui.strong("Журнали Windows (config.json)");
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui
                                        .small_button("+ Налаштувати")
                                        .on_hover_text("Додати журнали з цього ПК та коди подій")
                                        .clicked()
                                    {
                                        open_settings = true;
                                    }
                                },
                            );
                        });
                        ui.add_space(4.0);

                        let total_loaded = self.events.len();
                        let all_selected = self.selected_log_name.is_none();
                        if ui
                            .selectable_label(
                                all_selected,
                                format!("Усі активні журнали ({total_loaded})"),
                            )
                            .clicked()
                        {
                            self.selected_log_name = None;
                        }

                        ui.add_space(2.0);
                        let mut toggled_enable = false;
                        for log in &mut self.config.logs {
                            ui.horizontal(|ui| {
                                if ui.checkbox(&mut log.enabled, "").changed() {
                                    toggled_enable = true;
                                }

                                let count = self
                                    .per_channel_counts
                                    .get(&log.name)
                                    .copied()
                                    .unwrap_or(0);
                                let has_warn = self
                                    .warnings
                                    .iter()
                                    .find(|w| w.channel.eq_ignore_ascii_case(&log.name));

                                let is_sel = self.selected_log_name.as_deref() == Some(&log.name);
                                let mut text = format!("{} ({count})", log.label());
                                if has_warn.is_some() {
                                    text.push_str(" [!]");
                                }

                                let resp = ui.selectable_label(is_sel, text);
                                if let Some(w) = has_warn {
                                    resp.clone().on_hover_text(&w.message);
                                } else {
                                    resp.clone().on_hover_text(format!("Канал: {}", log.name));
                                }

                                if resp.clicked() {
                                    self.selected_log_name = Some(log.name.clone());
                                    if !log.enabled {
                                        log.enabled = true;
                                        toggled_enable = true;
                                    }
                                }
                            });
                        }

                        if toggled_enable {
                            self.query_needs_refresh = true;
                        }

                        ui.add_space(8.0);
                        ui.separator();
                        ui.add_space(6.0);

                        // Секція 2: Фільтр кодів подій із config.json для обраного журналу (або всіх)
                        if let Some(sel_name) = self.selected_log_name.clone() {
                            if let Some(log_cfg) = self
                                .config
                                .logs
                                .iter()
                                .find(|l| l.name == sel_name)
                                .cloned()
                            {
                                ui.strong(format!("Коди подій: {}", log_cfg.label()));
                                ui.label(
                                    egui::RichText::new(format!("Канал: {}", log_cfg.name))
                                        .small()
                                        .weak(),
                                );
                                ui.add_space(4.0);

                                let st = self
                                    .log_filters
                                    .entry(log_cfg.name.clone())
                                    .or_insert_with(|| LogFilterState::from_log_config(&log_cfg));

                                if log_cfg.event_ids.is_empty() {
                                    ui.label(
                                        egui::RichText::new(
                                            "У config.json для цього журналу не задано окремих кодів — показуються всі події.",
                                        )
                                        .small()
                                        .weak(),
                                    );
                                } else {
                                    ui.horizontal(|ui| {
                                        if ui.small_button("Усі").clicked() {
                                            for e in &log_cfg.event_ids {
                                                st.selected_config_ids.insert(e.id);
                                            }
                                            self.query_needs_refresh = true;
                                        }
                                        if ui.small_button("Жодного").clicked() {
                                            st.selected_config_ids.clear();
                                            self.query_needs_refresh = true;
                                        }
                                        ui.label(
                                            egui::RichText::new(format!(
                                                "Обрано: {}/{}",
                                                st.selected_config_ids.len(),
                                                log_cfg.event_ids.len()
                                            ))
                                            .small()
                                            .weak(),
                                        );
                                    });
                                    ui.add_space(4.0);

                                    let ch_lc = log_cfg.name.to_ascii_lowercase();
                                    for entry in &log_cfg.event_ids {
                                        let mut checked =
                                            st.selected_config_ids.contains(&entry.id);
                                        let hit_count = counts_by_log_and_id
                                            .get(&(ch_lc.clone(), entry.id))
                                            .copied()
                                            .unwrap_or(0);
                                        let label = if entry.name.trim().is_empty() {
                                            format!("{}  ({hit_count})", entry.id)
                                        } else {
                                            format!(
                                                "{} — {}  ({hit_count})",
                                                entry.id,
                                                entry.name.trim()
                                            )
                                        };
                                        if ui.checkbox(&mut checked, label).changed() {
                                            if checked {
                                                st.selected_config_ids.insert(entry.id);
                                            } else {
                                                st.selected_config_ids.remove(&entry.id);
                                            }
                                            self.query_needs_refresh = true;
                                        }
                                    }
                                }

                                ui.add_space(8.0);
                                ui.separator();
                                ui.add_space(6.0);

                                // Секція 3: Інші (власні) коди подій для обраного журналу
                                ui.strong("Інші коди подій (вручну)");
                                ui.label(
                                    egui::RichText::new(
                                        "Введіть додаткові коди через кому або діапазон (напр.: 104, 7001, 7030-7040):",
                                    )
                                    .small()
                                    .weak(),
                                );

                                let st = self
                                    .log_filters
                                    .entry(log_cfg.name.clone())
                                    .or_insert_with(|| LogFilterState::from_log_config(&log_cfg));

                                let edit_resp = ui.add(
                                    egui::TextEdit::singleline(&mut st.custom_ids_input)
                                        .hint_text("напр. 4624, 4625, 7030-7040")
                                        .desired_width(f32::INFINITY),
                                );
                                if edit_resp.changed() {
                                    st.reparse_custom();
                                    self.query_needs_refresh = true;
                                }
                                let pressed_enter = edit_resp.lost_focus()
                                    && ui.input(|i| i.key_pressed(egui::Key::Enter));

                                if let Some(err) = &st.custom_ids_error {
                                    ui.colored_label(egui::Color32::from_rgb(200, 40, 40), err);
                                } else if !st.parsed_custom_ids.is_empty() {
                                    let preview = st
                                        .parsed_custom_ids
                                        .iter()
                                        .map(EventIdPattern::display)
                                        .collect::<Vec<_>>()
                                        .join(", ");
                                    ui.label(
                                        egui::RichText::new(format!("Активні додаткові: {preview}"))
                                            .small()
                                            .color(egui::Color32::from_rgb(15, 108, 189)),
                                    );
                                }

                                ui.horizontal_wrapped(|ui| {
                                    if ui
                                        .checkbox(&mut st.use_custom_ids, "Враховувати")
                                        .changed()
                                    {
                                        self.query_needs_refresh = true;
                                    }
                                    if ui.button("Завантажити").clicked() || pressed_enter {
                                        if st.custom_ids_error.is_none() {
                                            trigger_refresh = true;
                                        }
                                    }
                                    if !st.custom_ids_input.is_empty()
                                        && ui.small_button("Очистити").clicked()
                                    {
                                        st.custom_ids_input.clear();
                                        st.reparse_custom();
                                        self.query_needs_refresh = true;
                                    }
                                });

                                if !st.parsed_custom_ids.is_empty()
                                    && st.custom_ids_error.is_none()
                                {
                                    if ui
                                        .small_button("Додати ці коди у config.json")
                                        .clicked()
                                    {
                                        save_custom_for_log = Some(log_cfg.name.clone());
                                    }
                                }
                            }
                        } else {
                            // Режим "Усі активні журнали": показуємо згортувані списки кодів по кожному активному журналу
                            ui.strong("Коди подій по журналах (config.json)");
                            ui.label(
                                egui::RichText::new(
                                    "Оберіть конкретний журнал вище або керуйте кодами кожного журналу окремо:",
                                )
                                .small()
                                .weak(),
                            );
                            ui.add_space(4.0);

                            let enabled_logs: Vec<LogConfig> = self
                                .config
                                .logs
                                .iter()
                                .filter(|l| l.enabled)
                                .cloned()
                                .collect();

                            for log_cfg in enabled_logs {
                                let st = self
                                    .log_filters
                                    .entry(log_cfg.name.clone())
                                    .or_insert_with(|| LogFilterState::from_log_config(&log_cfg));
                                let header = format!(
                                    "{} ({}/{})",
                                    log_cfg.label(),
                                    st.selected_config_ids.len(),
                                    log_cfg.event_ids.len()
                                );

                                egui::CollapsingHeader::new(header)
                                    .id_salt(("all_logs_cfg", &log_cfg.name))
                                    .default_open(false)
                                    .show(ui, |ui| {
                                        if log_cfg.event_ids.is_empty() {
                                            ui.label(
                                                egui::RichText::new("Без обмежень по кодах (усі події)")
                                                    .small()
                                                    .weak(),
                                            );
                                        } else {
                                            ui.horizontal(|ui| {
                                                if ui.small_button("Усі").clicked() {
                                                    for e in &log_cfg.event_ids {
                                                        st.selected_config_ids.insert(e.id);
                                                    }
                                                    self.query_needs_refresh = true;
                                                }
                                                if ui.small_button("Жодного").clicked() {
                                                    st.selected_config_ids.clear();
                                                    self.query_needs_refresh = true;
                                                }
                                            });
                                            let ch_lc = log_cfg.name.to_ascii_lowercase();
                                            for entry in &log_cfg.event_ids {
                                                let mut checked =
                                                    st.selected_config_ids.contains(&entry.id);
                                                let hit_count = counts_by_log_and_id
                                                    .get(&(ch_lc.clone(), entry.id))
                                                    .copied()
                                                    .unwrap_or(0);
                                                let lbl = if entry.name.trim().is_empty() {
                                                    format!("{} ({hit_count})", entry.id)
                                                } else {
                                                    format!(
                                                        "{} — {} ({hit_count})",
                                                        entry.id,
                                                        entry.name.trim()
                                                    )
                                                };
                                                if ui.checkbox(&mut checked, lbl).changed() {
                                                    if checked {
                                                        st.selected_config_ids.insert(entry.id);
                                                    } else {
                                                        st.selected_config_ids.remove(&entry.id);
                                                    }
                                                    self.query_needs_refresh = true;
                                                }
                                            }
                                        }
                                    });
                            }

                            ui.add_space(8.0);
                            ui.separator();
                            ui.add_space(6.0);

                            ui.strong("Інші коди подій (для всіх активних)");
                            ui.label(
                                egui::RichText::new(
                                    "Введіть додаткові коди для пошуку по всіх активних журналах (напр.: 104, 7045, 1000-1005):",
                                )
                                .small()
                                .weak(),
                            );
                            let resp = ui.add(
                                egui::TextEdit::singleline(&mut self.global_custom_ids_input)
                                    .hint_text("напр. 104, 7045, 4624-4625")
                                    .desired_width(f32::INFINITY),
                            );
                            if resp.changed() {
                                match parse_custom_event_ids(&self.global_custom_ids_input) {
                                    Ok(pats) => {
                                        self.global_custom_ids = pats;
                                        self.global_custom_ids_error = None;
                                    }
                                    Err(err) => {
                                        self.global_custom_ids.clear();
                                        self.global_custom_ids_error = Some(err);
                                    }
                                }
                                self.query_needs_refresh = true;
                            }
                            let pressed_enter = resp.lost_focus()
                                && ui.input(|i| i.key_pressed(egui::Key::Enter));

                            if let Some(err) = &self.global_custom_ids_error {
                                ui.colored_label(egui::Color32::from_rgb(200, 40, 40), err);
                            }

                            ui.horizontal(|ui| {
                                if ui
                                    .checkbox(&mut self.use_global_custom_ids, "Враховувати")
                                    .changed()
                                {
                                    self.query_needs_refresh = true;
                                }
                                if ui.button("Завантажити").clicked() || pressed_enter {
                                    if self.global_custom_ids_error.is_none() {
                                        trigger_refresh = true;
                                    }
                                }
                                if !self.global_custom_ids_input.is_empty()
                                    && ui.small_button("Очистити").clicked()
                                {
                                    self.global_custom_ids_input.clear();
                                    self.global_custom_ids.clear();
                                    self.global_custom_ids_error = None;
                                    self.query_needs_refresh = true;
                                }
                            });
                        }
                    });
            });

        if let Some(log_name) = save_custom_for_log {
            if let (Some(st), Some(log_cfg)) = (
                self.log_filters.get_mut(&log_name),
                self.config.logs.iter_mut().find(|l| l.name == log_name),
            ) {
                let mut added = 0usize;
                for p in &st.parsed_custom_ids {
                    for id in p.expand_limited(100) {
                        if !log_cfg.event_ids.iter().any(|e| e.id == id) {
                            log_cfg.event_ids.push(EventIdEntry::new(id, ""));
                            st.selected_config_ids.insert(id);
                            added += 1;
                        }
                    }
                }
                if added > 0 {
                    st.custom_ids_input.clear();
                    st.reparse_custom();
                    self.save_current_config_to_disk();
                } else {
                    self.status_message =
                        "Усі введені коди вже присутні у списку цього журналу.".to_string();
                    self.status_is_error = false;
                }
            }
        }

        if open_settings {
            self.open_settings_window(ui.ctx());
        }
        if trigger_refresh {
            self.start_query(ui.ctx(), true);
        }
    }

    fn render_bottom_panels(&mut self, ui: &mut egui::Ui) {
        // Рядок стану в самому низу
        egui::Panel::bottom("status_bar").show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                let color = if self.status_is_error {
                    egui::Color32::from_rgb(200, 40, 40)
                } else {
                    ui.visuals().text_color()
                };
                ui.colored_label(color, &self.status_message);

                if let Some(html_path) = self.last_exported_html.clone() {
                    ui.separator();
                    if ui.small_button("Відкрити HTML у браузері").clicked() {
                        open_file_default_app(&html_path);
                    }
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "ПК: {} | Конфіг: {}",
                            self.computer_name,
                            self.config_path
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("config.json")
                        ))
                        .small()
                        .weak(),
                    );
                });
            });
        });

        // Панель деталей обраної події
        egui::Panel::bottom("details_panel")
            .resizable(true)
            .default_size(220.0)
            .min_size(120.0)
            .max_size(450.0)
            .show(ui, |ui| {
                let selected_event = self.selected_event_key.as_ref().and_then(|(ch, rec_id)| {
                    self.events
                        .iter()
                        .find(|e| e.record_id == *rec_id && e.channel == *ch)
                });

                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.detail_tab, DetailTab::Details, "Опис події");
                    ui.selectable_value(&mut self.detail_tab, DetailTab::RawXml, "Сирий XML");

                    if let Some(ev) = selected_event {
                        ui.separator();
                        ui.label(
                            egui::RichText::new(format!(
                                "{} | Код {} | Record #{} | {}",
                                ev.channel, ev.event_id, ev.record_id, ev.time_local
                            ))
                            .small()
                            .weak(),
                        );

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("Копіювати XML").clicked() {
                                ui.ctx().copy_text(ev.raw_xml.clone());
                                self.status_message = "XML події скопійовано у буфер обміну.".into();
                                self.status_is_error = false;
                            }
                            if ui.small_button("Копіювати текст").clicked() {
                                let txt = format!(
                                    "Час: {}\nЖурнал: {}\nКод події: {}\nРівень: {}\nДжерело: {}\nКомп'ютер: {}\n\n{}",
                                    ev.time_local,
                                    ev.channel,
                                    ev.event_id,
                                    ev.level.label_uk(),
                                    ev.provider,
                                    ev.computer,
                                    ev.message
                                );
                                ui.ctx().copy_text(txt);
                                self.status_message =
                                    "Текст події скопійовано у буфер обміну.".into();
                                self.status_is_error = false;
                            }
                        });
                    }
                });
                ui.separator();

                if let Some(ev) = selected_event {
                    egui::ScrollArea::vertical()
                        .id_salt("details_scroll")
                        .auto_shrink([false, false])
                        .show(ui, |ui| match self.detail_tab {
                            DetailTab::Details => {
                                if let Some(cfg_name) =
                                    self.config.find_event_name(&ev.channel, ev.event_id)
                                {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.strong("Назва події (config.json):");
                                        ui.colored_label(
                                            egui::Color32::from_rgb(15, 108, 189),
                                            cfg_name,
                                        );
                                    });
                                }

                                ui.horizontal_wrapped(|ui| {
                                    ui.label(
                                        egui::RichText::new(format!("Джерело: {}", ev.provider))
                                            .small(),
                                    );
                                    ui.separator();
                                    ui.label(
                                        egui::RichText::new(format!("Комп'ютер: {}", ev.computer))
                                            .small(),
                                    );
                                    if !ev.user_sid.is_empty() {
                                        ui.separator();
                                        ui.label(
                                            egui::RichText::new(format!("SID: {}", ev.user_sid))
                                                .small(),
                                        );
                                    }
                                    ui.separator();
                                    ui.label(
                                        egui::RichText::new(format!(
                                            "Рівень: {} ({})",
                                            ev.level.label_uk(),
                                            ev.raw_level
                                        ))
                                        .small(),
                                    );
                                    if !ev.task.is_empty() {
                                        ui.separator();
                                        ui.label(
                                            egui::RichText::new(format!("Task: {}", ev.task))
                                                .small(),
                                        );
                                    }
                                    if !ev.opcode.is_empty() {
                                        ui.separator();
                                        ui.label(
                                            egui::RichText::new(format!("Opcode: {}", ev.opcode))
                                                .small(),
                                        );
                                    }
                                    if !ev.keywords.is_empty() {
                                        ui.separator();
                                        ui.label(
                                            egui::RichText::new(format!(
                                                "Keywords: {}",
                                                ev.keywords
                                            ))
                                            .small()
                                            .weak(),
                                        );
                                    }
                                    ui.separator();
                                    ui.label(
                                        egui::RichText::new(format!("UTC: {}", ev.time_utc_iso))
                                            .small()
                                            .weak(),
                                    );
                                });
                                ui.add_space(4.0);

                                let mut msg_ro = ev.message.clone();
                                ui.add(
                                    egui::TextEdit::multiline(&mut msg_ro)
                                        .desired_width(f32::INFINITY)
                                        .desired_rows(4)
                                        .interactive(true),
                                );

                                if !ev.event_data.is_empty() {
                                    ui.add_space(6.0);
                                    ui.strong("Параметри EventData:");
                                    egui::Grid::new("event_data_grid")
                                        .striped(true)
                                        .num_columns(2)
                                        .spacing([12.0, 3.0])
                                        .show(ui, |ui| {
                                            for (k, v) in &ev.event_data {
                                                let key = if k.is_empty() { "Data" } else { k };
                                                ui.strong(key);
                                                ui.label(v);
                                                ui.end_row();
                                            }
                                        });
                                }
                            }
                            DetailTab::RawXml => {
                                let mut xml_ro = ev.raw_xml.clone();
                                ui.add(
                                    egui::TextEdit::multiline(&mut xml_ro)
                                        .font(egui::TextStyle::Monospace)
                                        .desired_width(f32::INFINITY)
                                        .desired_rows(8),
                                );
                            }
                        });
                } else {
                    ui.centered_and_justified(|ui| {
                        ui.label(
                            egui::RichText::new(
                                "Оберіть рядок у таблиці подій для перегляду повного опису та XML.",
                            )
                            .weak(),
                        );
                    });
                }
            });
    }

    fn render_central_table(&mut self, ui: &mut egui::Ui, visible_indices: &[usize]) {
        egui::CentralPanel::default().show(ui, |ui| {
            // Банер попереджень (наприклад, відмовлено у доступі до журналу Security)
            if !self.warnings.is_empty() {
                let mut elevate_now = false;
                let has_access_denied = self.warnings.iter().any(|w| w.access_denied);
                egui::Frame::group(ui.style())
                    .fill(if self.dark_mode {
                        egui::Color32::from_rgb(65, 45, 18)
                    } else {
                        egui::Color32::from_rgb(255, 247, 224)
                    })
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.vertical(|ui| {
                                for w in &self.warnings {
                                    ui.label(
                                        egui::RichText::new(format!("⚠ {}: {}", w.channel, w.message))
                                            .small()
                                            .color(if self.dark_mode {
                                                egui::Color32::from_rgb(253, 224, 71)
                                            } else {
                                                egui::Color32::from_rgb(146, 64, 14)
                                            }),
                                    );
                                }
                            });
                            if has_access_denied && !self.is_elevated {
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    egui::RichText::new(
                                                        "Запросити права адміністратора (UAC)",
                                                    )
                                                    .strong()
                                                    .color(egui::Color32::WHITE),
                                                )
                                                .fill(egui::Color32::from_rgb(15, 108, 189)),
                                            )
                                            .clicked()
                                        {
                                            elevate_now = true;
                                        }
                                    },
                                );
                            }
                        });
                    });
                ui.add_space(4.0);
                if elevate_now {
                    let denied: Vec<String> = self
                        .warnings
                        .iter()
                        .filter(|w| w.access_denied)
                        .map(|w| w.channel.clone())
                        .collect();
                    self.request_uac_elevation(ui.ctx(), &denied);
                }
            }

            // Панель фільтрів таблиці
            ui.horizontal_wrapped(|ui| {
                ui.label("Пошук:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.search_query)
                        .hint_text("Код, назва, джерело, текст повідомлення...")
                        .desired_width(250.0),
                );
                if !self.search_query.is_empty() && ui.small_button("×").clicked() {
                    self.search_query.clear();
                }

                ui.separator();

                ui.toggle_value(&mut self.show_critical, "Критичні");
                ui.toggle_value(&mut self.show_error, "Помилки");
                ui.toggle_value(&mut self.show_warning, "Попередження");
                ui.toggle_value(&mut self.show_info, "Інформація");
                ui.toggle_value(&mut self.show_verbose, "Детально");

                ui.separator();

                egui::ComboBox::from_id_salt("time_filter_combo")
                    .width(120.0)
                    .selected_text(self.time_filter.label())
                    .show_ui(ui, |ui| {
                        for tf in [
                            TimeFilter::All,
                            TimeFilter::LastHour,
                            TimeFilter::Last24Hours,
                            TimeFilter::Last7Days,
                            TimeFilter::Last30Days,
                        ] {
                            ui.selectable_value(&mut self.time_filter, tf, tf.label());
                        }
                    });

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "Показано: {} / {}",
                            visible_indices.len(),
                            self.events.len()
                        ))
                        .strong(),
                    );
                });
            });

            ui.add_space(4.0);
            ui.separator();

            // Віртуалізована таблиця подій
            let available_height = ui.available_height().max(120.0);
            let dark_mode = self.dark_mode;

            let mut clicked_sort: Option<SortColumn> = None;
            let mut new_selection: Option<(String, u64)> = None;

            let mut sort_header = |ui: &mut egui::Ui, col: SortColumn, title: &str| {
                let arrow = if self.sort_column == col {
                    if self.sort_ascending { " ▲" } else { " ▼" }
                } else {
                    ""
                };
                if ui
                    .add(egui::Button::new(egui::RichText::new(format!("{title}{arrow}")).strong()).frame(false))
                    .clicked()
                {
                    clicked_sort = Some(col);
                }
            };

            TableBuilder::new(ui)
                .striped(true)
                .resizable(true)
                .sense(egui::Sense::click())
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .min_scrolled_height(available_height)
                .column(Column::initial(142.0).at_least(115.0)) // Час
                .column(Column::initial(104.0).at_least(85.0)) // Рівень
                .column(Column::initial(155.0).at_least(95.0)) // Журнал
                .column(Column::initial(95.0).at_least(70.0)) // Код
                .column(Column::initial(185.0).at_least(110.0)) // Джерело
                .column(Column::remainder().at_least(200.0)) // Повідомлення
                .header(26.0, |mut header| {
                    header.col(|ui| sort_header(ui, SortColumn::Time, "Час"));
                    header.col(|ui| sort_header(ui, SortColumn::Level, "Рівень"));
                    header.col(|ui| sort_header(ui, SortColumn::Channel, "Журнал"));
                    header.col(|ui| sort_header(ui, SortColumn::EventId, "Код події"));
                    header.col(|ui| sort_header(ui, SortColumn::Provider, "Джерело"));
                    header.col(|ui| sort_header(ui, SortColumn::Message, "Повідомлення"));
                })
                .body(|body| {
                    body.rows(24.0, visible_indices.len(), |mut row| {
                        let idx = visible_indices[row.index()];
                        let ev = &self.events[idx];
                        let is_selected = self
                            .selected_event_key
                            .as_ref()
                            .is_some_and(|(ch, rid)| *rid == ev.record_id && *ch == ev.channel);
                        row.set_selected(is_selected);

                        let cfg_name = self.config.find_event_name(&ev.channel, ev.event_id);

                        row.col(|ui| {
                            ui.label(&ev.time_local);
                        });
                        row.col(|ui| {
                            let color = level_color(ev.level, dark_mode);
                            ui.colored_label(color, egui::RichText::new(ev.level.label_uk()).strong());
                        });
                        row.col(|ui| {
                            ui.add(egui::Label::new(&ev.channel).truncate());
                        });
                        row.col(|ui| {
                            let resp = ui.strong(ev.event_id.to_string());
                            if let Some(name) = cfg_name {
                                resp.on_hover_text(name);
                            }
                        });
                        row.col(|ui| {
                            ui.add(egui::Label::new(&ev.provider).truncate());
                        });
                        row.col(|ui| {
                            let preview = if let Some(name) = cfg_name {
                                format!("[{name}] {}", ev.message_preview)
                            } else {
                                ev.message_preview.clone()
                            };
                            ui.add(egui::Label::new(preview).truncate());
                        });

                        if row.response().clicked() {
                            new_selection = Some((ev.channel.clone(), ev.record_id));
                        }
                    });
                });

            if let Some(col) = clicked_sort {
                if self.sort_column == col {
                    self.sort_ascending = !self.sort_ascending;
                } else {
                    self.sort_column = col;
                    self.sort_ascending = matches!(
                        col,
                        SortColumn::Channel | SortColumn::Provider | SortColumn::EventId
                    );
                }
            }
            if let Some(sel) = new_selection {
                self.selected_event_key = Some(sel);
            }
        });
    }

    fn render_settings_window(&mut self, ctx: &egui::Context) {
        if !self.show_settings_window {
            return;
        }

        let mut open = self.show_settings_window;
        let mut rescan_channels = false;
        let mut save_and_reload = false;
        let mut save_only = false;
        let mut close_discard = false;

        egui::Window::new("Налаштування журналів Windows та кодів подій (config.json)")
            .open(&mut open)
            .resizable(true)
            .collapsible(false)
            .default_size([980.0, 640.0])
            .min_size([740.0, 480.0])
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "Файл конфігурації: {}",
                            self.config_path.display()
                        ))
                        .small()
                        .weak(),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if self.settings_draft.query_limit_mode == QueryLimitMode::DateRange {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.settings_draft.date_to)
                                    .hint_text("31.12.2026")
                                    .desired_width(82.0),
                            );
                            ui.label("по:");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.settings_draft.date_from)
                                    .hint_text("01.12.2026")
                                    .desired_width(82.0),
                            );
                            ui.label("з:");
                        }
                        let settings_combo_h = ui
                            .input(|i| i.viewport().inner_rect)
                            .map(|r| (r.height() - 100.0).clamp(340.0, 520.0))
                            .unwrap_or(420.0);
                        egui::ComboBox::from_id_salt("settings_max_events_combo")
                            .width(106.0)
                            .height(settings_combo_h)
                            .selected_text(self.settings_draft.limit_label_uk())
                            .show_ui(ui, |ui| {
                                for val in [100usize, 250, 500, 1000, 2500, 5000] {
                                    let selected = self.settings_draft.query_limit_mode
                                        == QueryLimitMode::Count
                                        && self.settings_draft.max_events_per_log == val;
                                    if ui.selectable_label(selected, val.to_string()).clicked() {
                                        self.settings_draft.query_limit_mode =
                                            QueryLimitMode::Count;
                                        self.settings_draft.max_events_per_log = val;
                                    }
                                }
                                ui.separator();
                                if ui
                                    .selectable_label(
                                        self.settings_draft.query_limit_mode
                                            == QueryLimitMode::Today,
                                        "Сьогодні",
                                    )
                                    .clicked()
                                {
                                    self.settings_draft.query_limit_mode = QueryLimitMode::Today;
                                }
                                if ui
                                    .selectable_label(
                                        self.settings_draft.query_limit_mode
                                            == QueryLimitMode::Week,
                                        "Тиждень",
                                    )
                                    .clicked()
                                {
                                    self.settings_draft.query_limit_mode = QueryLimitMode::Week;
                                }
                                if ui
                                    .selectable_label(
                                        self.settings_draft.query_limit_mode
                                            == QueryLimitMode::DateRange,
                                        "За період",
                                    )
                                    .clicked()
                                {
                                    self.settings_draft.query_limit_mode =
                                        QueryLimitMode::DateRange;
                                }
                                ui.separator();
                                if ui
                                    .selectable_label(
                                        self.settings_draft.query_limit_mode == QueryLimitMode::All,
                                        "Всі",
                                    )
                                    .clicked()
                                {
                                    self.settings_draft.query_limit_mode = QueryLimitMode::All;
                                }
                            });
                        ui.label("Ліміт/журнал:");
                        ui.separator();
                        ui.selectable_value(&mut self.settings_draft.dark_mode, true, "Темна");
                        ui.selectable_value(&mut self.settings_draft.dark_mode, false, "Світла");
                        ui.label("Тема:");
                    });
                });
                ui.separator();

                let body_height = (ui.available_height() - 56.0).max(260.0);

                ui.columns(2, |cols| {
                    // ЛІВА КОЛОНКА: локальні журнали Windows безпосередньо з цього комп'ютера
                    cols[0].vertical(|ui| {
                        ui.horizontal(|ui| {
                            ui.strong(format!(
                                "Журнали Windows на цьому ПК ({})",
                                self.local_channels.len()
                            ));
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if self.local_channels_loading {
                                        ui.spinner();
                                    } else if ui.small_button("Оновити з ПК").clicked() {
                                        rescan_channels = true;
                                    }
                                },
                            );
                        });
                        ui.add_space(4.0);

                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.settings_channel_search)
                                    .hint_text("Пошук журналу (System, Defender, TaskScheduler...)")
                                    .desired_width(ui.available_width() - 125.0),
                            );
                            ui.checkbox(&mut self.settings_hide_added_channels, "Лише нові");
                        });

                        if let Some(err) = &self.local_channels_error {
                            ui.colored_label(egui::Color32::from_rgb(200, 40, 40), err);
                        }

                        ui.add_space(4.0);

                        let existing_lc: HashSet<String> = self
                            .settings_draft
                            .logs
                            .iter()
                            .map(|l| l.name.to_ascii_lowercase())
                            .collect();
                        let search_lc = self.settings_channel_search.trim().to_lowercase();

                        let list_h = (body_height - 108.0).max(150.0);
                        egui::Frame::group(ui.style()).show(ui, |ui| {
                            egui::ScrollArea::vertical()
                                .id_salt("local_channels_scroll")
                                .max_height(list_h)
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    if self.local_channels_loading && self.local_channels.is_empty()
                                    {
                                        ui.label("Сканування журналів Windows на цьому ПК...");
                                    } else {
                                        let mut shown = 0usize;
                                        let mut channel_to_add: Option<String> = None;

                                        for ch in &self.local_channels {
                                            let already_added =
                                                existing_lc.contains(&ch.to_ascii_lowercase());
                                            if self.settings_hide_added_channels && already_added {
                                                continue;
                                            }
                                            if !search_lc.is_empty()
                                                && !ch.to_lowercase().contains(&search_lc)
                                            {
                                                continue;
                                            }
                                            shown += 1;

                                            ui.horizontal(|ui| {
                                                if already_added {
                                                    ui.colored_label(
                                                        egui::Color32::from_rgb(22, 130, 58),
                                                        "✓",
                                                    );
                                                } else if ui.small_button("+ Додати").clicked() {
                                                    channel_to_add = Some(ch.clone());
                                                }
                                                ui.add(egui::Label::new(ch).truncate())
                                                    .on_hover_text(ch);
                                            });
                                        }

                                        if shown == 0 {
                                            ui.label(
                                                egui::RichText::new("Журналів за запитом не знайдено.")
                                                    .weak(),
                                            );
                                        }

                                        if let Some(ch_name) = channel_to_add {
                                            self.settings_draft.logs.push(LogConfig {
                                                name: ch_name.clone(),
                                                display_name: None,
                                                enabled: true,
                                                event_ids: Vec::new(),
                                            });
                                            self.settings_selected_log_idx =
                                                Some(self.settings_draft.logs.len() - 1);
                                            self.settings_feedback = Some((
                                                false,
                                                format!("Додано журнал '{ch_name}'."),
                                            ));
                                        }
                                    }
                                });
                        });

                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.settings_manual_channel)
                                    .hint_text("Або введіть точну назву каналу вручну...")
                                    .desired_width(ui.available_width() - 80.0),
                            );
                            if ui.button("+ Додати").clicked() {
                                let name = self.settings_manual_channel.trim().to_string();
                                if name.is_empty() {
                                    self.settings_feedback = Some((
                                        true,
                                        "Введіть назву журналу Windows.".to_string(),
                                    ));
                                } else if self
                                    .settings_draft
                                    .logs
                                    .iter()
                                    .any(|l| l.name.eq_ignore_ascii_case(&name))
                                {
                                    self.settings_feedback = Some((
                                        true,
                                        format!("Журнал '{name}' уже додано до конфігурації."),
                                    ));
                                } else {
                                    self.settings_draft.logs.push(LogConfig {
                                        name: name.clone(),
                                        display_name: None,
                                        enabled: true,
                                        event_ids: Vec::new(),
                                    });
                                    self.settings_selected_log_idx =
                                        Some(self.settings_draft.logs.len() - 1);
                                    self.settings_manual_channel.clear();
                                    self.settings_feedback =
                                        Some((false, format!("Додано журнал '{name}'.")));
                                }
                            }
                        });
                    });

                    // ПРАВА КОЛОНКА: обрані журнали та коди подій (код, назва)
                    cols[1].vertical(|ui| {
                        ui.strong(format!(
                            "Обрані журнали для config.json ({})",
                            self.settings_draft.logs.len()
                        ));
                        ui.add_space(4.0);

                        let logs_list_h = (body_height * 0.34).clamp(110.0, 210.0);
                        let mut remove_log_idx: Option<usize> = None;
                        let mut move_up_idx: Option<usize> = None;
                        let mut move_down_idx: Option<usize> = None;

                        egui::Frame::group(ui.style()).show(ui, |ui| {
                            egui::ScrollArea::vertical()
                                .id_salt("draft_logs_scroll")
                                .max_height(logs_list_h)
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    if self.settings_draft.logs.is_empty() {
                                        ui.label(
                                            egui::RichText::new(
                                                "Список порожній. Додайте журнали Windows зі списку ліворуч.",
                                            )
                                            .weak(),
                                        );
                                    }
                                    let len = self.settings_draft.logs.len();
                                    for i in 0..len {
                                        let is_sel = self.settings_selected_log_idx == Some(i);
                                        ui.horizontal(|ui| {
                                            ui.checkbox(&mut self.settings_draft.logs[i].enabled, "");
                                            let lbl = format!(
                                                "{}  [кодів: {}]",
                                                self.settings_draft.logs[i].label(),
                                                self.settings_draft.logs[i].event_ids.len()
                                            );
                                            if ui.selectable_label(is_sel, lbl).clicked() {
                                                self.settings_selected_log_idx = Some(i);
                                            }
                                            ui.with_layout(
                                                egui::Layout::right_to_left(egui::Align::Center),
                                                |ui| {
                                                    if ui
                                                        .small_button("×")
                                                        .on_hover_text("Видалити журнал із config.json")
                                                        .clicked()
                                                    {
                                                        remove_log_idx = Some(i);
                                                    }
                                                    if i + 1 < len
                                                        && ui.small_button("▼").clicked()
                                                    {
                                                        move_down_idx = Some(i);
                                                    }
                                                    if i > 0 && ui.small_button("▲").clicked() {
                                                        move_up_idx = Some(i);
                                                    }
                                                },
                                            );
                                        });
                                    }
                                });
                        });

                        if let Some(idx) = remove_log_idx {
                            self.settings_draft.logs.remove(idx);
                            self.settings_selected_log_idx =
                                if self.settings_draft.logs.is_empty() {
                                    None
                                } else {
                                    Some(idx.min(self.settings_draft.logs.len() - 1))
                                };
                        } else if let Some(idx) = move_up_idx {
                            self.settings_draft.logs.swap(idx - 1, idx);
                            self.settings_selected_log_idx = Some(idx - 1);
                        } else if let Some(idx) = move_down_idx {
                            self.settings_draft.logs.swap(idx, idx + 1);
                            self.settings_selected_log_idx = Some(idx + 1);
                        }

                        ui.add_space(6.0);
                        ui.separator();
                        ui.add_space(4.0);

                        // Редактор обраного журналу та його кодів подій (код, назва)
                        if let Some(sel_idx) = self.settings_selected_log_idx {
                            if let Some(log) = self.settings_draft.logs.get_mut(sel_idx) {
                                ui.strong(format!("Коди подій для журналу: {}", log.name));

                                ui.horizontal(|ui| {
                                    ui.label("Відображувана назва:");
                                    let mut disp = log.display_name.clone().unwrap_or_default();
                                    if ui
                                        .add(
                                            egui::TextEdit::singleline(&mut disp)
                                                .hint_text("Необов'язково (за замовчуванням — назва каналу)")
                                                .desired_width(f32::INFINITY),
                                        )
                                        .changed()
                                    {
                                        log.display_name = if disp.trim().is_empty() {
                                            None
                                        } else {
                                            Some(disp)
                                        };
                                    }
                                });

                                ui.add_space(4.0);

                                // Форма додавання нової пари (код, назва)
                                ui.horizontal(|ui| {
                                    ui.label("Код:");
                                    let id_resp = ui.add(
                                        egui::TextEdit::singleline(&mut self.settings_new_event_id)
                                            .hint_text("4624")
                                            .desired_width(72.0),
                                    );
                                    ui.label("Назва:");
                                    let name_resp = ui.add(
                                        egui::TextEdit::singleline(
                                            &mut self.settings_new_event_name,
                                        )
                                        .hint_text("Назва / опис події")
                                        .desired_width((ui.available_width() - 92.0).max(100.0)),
                                    );
                                    let enter_pressed = (id_resp.lost_focus()
                                        || name_resp.lost_focus())
                                        && ui.input(|i| i.key_pressed(egui::Key::Enter));

                                    if ui.button("+ Додати").clicked() || enter_pressed {
                                        let id_str = self.settings_new_event_id.trim();
                                        let name_str = self.settings_new_event_name.trim();
                                        match id_str.parse::<u32>() {
                                            Ok(id) => {
                                                if let Some(existing) =
                                                    log.event_ids.iter_mut().find(|e| e.id == id)
                                                {
                                                    existing.name = name_str.to_string();
                                                    self.settings_feedback = Some((
                                                        false,
                                                        format!(
                                                            "Оновлено назву для коду {id} у журналі '{}'.",
                                                            log.name
                                                        ),
                                                    ));
                                                } else {
                                                    log.event_ids
                                                        .push(EventIdEntry::new(id, name_str));
                                                    self.settings_feedback = Some((
                                                        false,
                                                        format!(
                                                            "Додано код {id} до журналу '{}'.",
                                                            log.name
                                                        ),
                                                    ));
                                                }
                                                self.settings_new_event_id.clear();
                                                self.settings_new_event_name.clear();
                                            }
                                            Err(_) => {
                                                self.settings_feedback = Some((
                                                    true,
                                                    format!(
                                                        "Некоректний код події: '{id_str}' (введіть ціле додатне число)."
                                                    ),
                                                ));
                                            }
                                        }
                                    }
                                });

                                ui.add_space(4.0);

                                let codes_h = (body_height - logs_list_h - 135.0).max(110.0);
                                let mut remove_code_idx: Option<usize> = None;

                                egui::Frame::group(ui.style()).show(ui, |ui| {
                                    egui::ScrollArea::vertical()
                                        .id_salt(("draft_codes_scroll", sel_idx))
                                        .max_height(codes_h)
                                        .auto_shrink([false, false])
                                        .show(ui, |ui| {
                                            if log.event_ids.is_empty() {
                                                ui.label(
                                                    egui::RichText::new(
                                                        "Кодів подій ще не додано — журнал показуватиме всі події (до ліміту). Додайте пару (код, назва) вище.",
                                                    )
                                                    .small()
                                                    .weak(),
                                                );
                                            } else {
                                                for (ci, entry) in
                                                    log.event_ids.iter_mut().enumerate()
                                                {
                                                    ui.horizontal(|ui| {
                                                        ui.add_sized(
                                                            [58.0, 20.0],
                                                            egui::Label::new(
                                                                egui::RichText::new(
                                                                    entry.id.to_string(),
                                                                )
                                                                .strong(),
                                                            ),
                                                        );
                                                        ui.add(
                                                            egui::TextEdit::singleline(
                                                                &mut entry.name,
                                                            )
                                                            .hint_text("Назва події...")
                                                            .desired_width(
                                                                (ui.available_width() - 34.0)
                                                                    .max(80.0),
                                                            ),
                                                        );
                                                        if ui
                                                            .small_button("×")
                                                            .on_hover_text("Видалити код події")
                                                            .clicked()
                                                        {
                                                            remove_code_idx = Some(ci);
                                                        }
                                                    });
                                                }
                                            }
                                        });
                                });

                                if let Some(ci) = remove_code_idx {
                                    log.event_ids.remove(ci);
                                }
                            }
                        } else {
                            ui.label(
                                egui::RichText::new(
                                    "Оберіть журнал вище, щоб редагувати його коди подій (код, назва).",
                                )
                                .weak(),
                            );
                        }
                    });
                });

                ui.add_space(6.0);
                ui.separator();

                ui.horizontal(|ui| {
                    if let Some((is_err, msg)) = &self.settings_feedback {
                        let color = if *is_err {
                            egui::Color32::from_rgb(200, 40, 40)
                        } else {
                            egui::Color32::from_rgb(22, 130, 58)
                        };
                        ui.colored_label(color, msg);
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Скасувати").clicked() {
                            close_discard = true;
                        }
                        if ui.button("Зберегти в config.json").clicked() {
                            save_only = true;
                        }
                        if ui
                            .add(
                                egui::Button::new(
                                    egui::RichText::new("Зберегти в config.json та оновити")
                                        .strong()
                                        .color(egui::Color32::WHITE),
                                )
                                .fill(egui::Color32::from_rgb(15, 108, 189)),
                            )
                            .clicked()
                        {
                            save_and_reload = true;
                        }
                    });
                });
            });

        self.show_settings_window = open && !close_discard;

        if rescan_channels {
            self.start_local_channels_scan(ctx);
        }

        if save_only || save_and_reload {
            self.settings_draft.window = self.config.window.clone().sanitized();
            let normalized = self.settings_draft.clone().normalized();
            match save_config(&self.config_path, &normalized) {
                Ok(()) => {
                    self.dark_mode = normalized.dark_mode;
                    apply_theme(ctx, self.dark_mode);
                    self.last_saved_window = normalized.window.clone();
                    self.config = normalized;
                    self.ensure_log_filters_synced(true);
                    self.status_message = format!(
                        "Налаштування збережено у {}",
                        self.config_path.display()
                    );
                    self.status_is_error = false;
                    self.settings_feedback = Some((
                        false,
                        format!("Успішно збережено у {}", self.config_path.display()),
                    ));
                    if save_and_reload {
                        self.show_settings_window = false;
                        self.start_query(ctx, true);
                    } else {
                        self.query_needs_refresh = true;
                    }
                }
                Err(err) => {
                    self.settings_feedback = Some((true, err));
                }
            }
        }
    }
}

impl eframe::App for EventViewerApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.update_window_state_from_viewport(ui);
        self.poll_background_tasks();
        let visible_indices = self.filtered_sorted_indices();

        self.render_top_bar(ui, &visible_indices);
        self.render_bottom_panels(ui);
        self.render_left_sidebar(ui);
        self.render_central_table(ui, &visible_indices);
        self.render_settings_window(ui.ctx());
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.persist_window_state_if_changed();
        let _ = save_limit_settings_only(&self.config_path, &self.config);
    }
}

fn level_color(level: EventLevel, dark_mode: bool) -> egui::Color32 {
    if dark_mode {
        match level {
            EventLevel::Critical => egui::Color32::from_rgb(248, 113, 113),
            EventLevel::Error => egui::Color32::from_rgb(252, 165, 165),
            EventLevel::Warning => egui::Color32::from_rgb(251, 191, 36),
            EventLevel::Information => egui::Color32::from_rgb(96, 165, 250),
            EventLevel::Verbose => egui::Color32::from_rgb(148, 163, 184),
        }
    } else {
        match level {
            EventLevel::Critical => egui::Color32::from_rgb(153, 27, 27),
            EventLevel::Error => egui::Color32::from_rgb(210, 32, 32),
            EventLevel::Warning => egui::Color32::from_rgb(180, 83, 9),
            EventLevel::Information => egui::Color32::from_rgb(29, 78, 216),
            EventLevel::Verbose => egui::Color32::from_rgb(100, 116, 139),
        }
    }
}

fn open_file_default_app(path: &Path) {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let op: Vec<u16> = "open\0".encode_utf16().collect();
    let file: Vec<u16> = path
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            op.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        );
    }
}
