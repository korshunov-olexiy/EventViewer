use crate::config::{DateRangeFilter, EventIdPattern};
use chrono::{DateTime, Local, Utc};
use quick_xml::Reader;
use quick_xml::events::Event as XmlEvent;
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_EVT_CHANNEL_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER,
    ERROR_NO_MORE_ITEMS, GetLastError,
};
use windows_sys::Win32::System::EventLog::{
    EVT_HANDLE, EvtClose, EvtFormatMessage, EvtFormatMessageEvent, EvtNext, EvtNextChannelPath,
    EvtOpenChannelEnum, EvtOpenPublisherMetadata, EvtQuery, EvtQueryChannelPath,
    EvtQueryReverseDirection, EvtRender, EvtRenderEventXml,
};

const MAX_XPATH_CLAUSES_PER_QUERY: usize = 12;
const EVT_NEXT_BATCH_SIZE: usize = 64;
const ERROR_EVT_INVALID_QUERY: u32 = 15001;

/// RAII-обгортка над Win32 `EVT_HANDLE`, яка гарантує виклик `EvtClose`.
struct EvtHandle(EVT_HANDLE);

impl EvtHandle {
    fn new(raw: EVT_HANDLE) -> Option<Self> {
        if raw == 0 { None } else { Some(Self(raw)) }
    }

    fn raw(&self) -> EVT_HANDLE {
        self.0
    }
}

impl Drop for EvtHandle {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                EvtClose(self.0);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EventLevel {
    Critical = 1,
    Error = 2,
    Warning = 3,
    Information = 4,
    Verbose = 5,
}

impl EventLevel {
    pub fn from_raw(level: u8) -> Self {
        match level {
            1 => Self::Critical,
            2 => Self::Error,
            3 => Self::Warning,
            5 => Self::Verbose,
            // 0 = LogAlways (часто використовується в Security/Audit як інформаційна подія), 4 = Info
            _ => Self::Information,
        }
    }

    pub fn label_uk(&self) -> &'static str {
        match self {
            Self::Critical => "Критична",
            Self::Error => "Помилка",
            Self::Warning => "Попередження",
            Self::Information => "Інформація",
            Self::Verbose => "Детально",
        }
    }

    pub fn css_class(&self) -> &'static str {
        match self {
            Self::Critical => "lvl-critical",
            Self::Error => "lvl-error",
            Self::Warning => "lvl-warning",
            Self::Information => "lvl-info",
            Self::Verbose => "lvl-verbose",
        }
    }
}

#[derive(Debug, Clone)]
pub struct EventRecord {
    pub record_id: u64,
    pub event_id: u32,
    pub channel: String,
    pub provider: String,
    pub computer: String,
    pub user_sid: String,
    pub level: EventLevel,
    pub raw_level: u8,
    pub task: String,
    pub opcode: String,
    pub keywords: String,
    pub timestamp_utc_ms: i64,
    pub time_local: String,
    pub time_utc_iso: String,
    pub message: String,
    pub message_preview: String,
    pub event_data: Vec<(String, String)>,
    pub raw_xml: String,
}

#[derive(Debug, Clone)]
pub struct LogQuerySpec {
    pub channel: String,
    pub patterns: Vec<EventIdPattern>,
    /// `None` означає завантаження всіх подій без обмеження кількості ("Всі" або "За період").
    pub max_events: Option<usize>,
    /// Необов'язковий діапазон дат у UTC для XPath-фільтра `TimeCreated/@SystemTime`.
    pub date_range: Option<DateRangeFilter>,
}

#[derive(Debug, Clone)]
pub struct LogWarning {
    pub channel: String,
    pub message: String,
    pub access_denied: bool,
}

#[derive(Debug, Clone)]
pub struct QueryResult {
    pub events: Vec<EventRecord>,
    pub warnings: Vec<LogWarning>,
    pub per_channel_counts: HashMap<String, usize>,
    pub elapsed_ms: u128,
    pub cancelled: bool,
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn wide_slice_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

fn win32_error_message_uk(code: u32) -> String {
    match code {
        ERROR_ACCESS_DENIED => {
            "Відмовлено у доступі (запустіть EventViewer від імені адміністратора)".to_string()
        }
        ERROR_EVT_CHANNEL_NOT_FOUND => {
            "Системний журнал не знайдено на цьому комп'ютері".to_string()
        }
        ERROR_EVT_INVALID_QUERY => "Некоректний XPath-запит журналу подій".to_string(),
        other => format!("Помилка Windows Event Log API (код Win32: {other})"),
    }
}

/// Повертає список усіх реальних каналів (журналів подій Windows), зареєстрованих
/// безпосередньо на поточному комп'ютері (через `EvtOpenChannelEnum` / `EvtNextChannelPath`).
pub fn enumerate_local_channels() -> Result<Vec<String>, String> {
    let enum_handle = unsafe { EvtOpenChannelEnum(0, 0) };
    let Some(enum_handle) = EvtHandle::new(enum_handle) else {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "Не вдалося отримати список журналів Windows: {}",
            win32_error_message_uk(err)
        ));
    };

    let mut channels = Vec::new();
    let mut buffer: Vec<u16> = vec![0u16; 512];

    loop {
        let mut used: u32 = 0;
        let ok = unsafe {
            EvtNextChannelPath(
                enum_handle.raw(),
                buffer.len() as u32,
                buffer.as_mut_ptr(),
                &mut used,
            )
        };

        if ok != 0 {
            let name = wide_slice_to_string(&buffer[..(used as usize).min(buffer.len())]);
            if !name.is_empty() {
                channels.push(name);
            }
            continue;
        }

        let err = unsafe { GetLastError() };
        if err == ERROR_NO_MORE_ITEMS {
            break;
        } else if err == ERROR_INSUFFICIENT_BUFFER {
            buffer.resize(used as usize + 1, 0);
            let mut used_retry: u32 = 0;
            let ok_retry = unsafe {
                EvtNextChannelPath(
                    enum_handle.raw(),
                    buffer.len() as u32,
                    buffer.as_mut_ptr(),
                    &mut used_retry,
                )
            };
            if ok_retry != 0 {
                let name = wide_slice_to_string(&buffer[..(used_retry as usize).min(buffer.len())]);
                if !name.is_empty() {
                    channels.push(name);
                }
            }
        } else {
            return Err(format!(
                "Помилка переліку журналів Windows: {}",
                win32_error_message_uk(err)
            ));
        }
    }

    // Класичні системні журнали показуємо вгорі списку, далі — за алфавітом.
    fn priority(name: &str) -> u8 {
        match name.to_ascii_lowercase().as_str() {
            "system" => 0,
            "application" => 1,
            "security" => 2,
            "setup" => 3,
            "forwardedevents" => 4,
            "windows powershell" => 5,
            _ => 10,
        }
    }

    channels.sort_by(|a, b| {
        priority(a)
            .cmp(&priority(b))
            .then_with(|| a.to_ascii_lowercase().cmp(&b.to_ascii_lowercase()))
    });

    Ok(channels)
}

/// Будує один або кілька XPath-запитів із чанкінгом по ≤12 умов (обхід обмеження
/// двигуна XPath Windows Event Log) та опційним фільтром `TimeCreated/@SystemTime`.
pub fn build_xpath_queries(
    patterns: &[EventIdPattern],
    date_range: Option<&DateRangeFilter>,
) -> Vec<String> {
    let time_clause = date_range.map(|r| {
        format!(
            "TimeCreated[@SystemTime>='{}' and @SystemTime<='{}']",
            r.start_iso_utc, r.end_iso_utc
        )
    });

    if patterns.is_empty() {
        return match time_clause {
            Some(tc) => vec![format!("*[System[{tc}]]")],
            None => vec!["*".to_string()],
        };
    }

    patterns
        .chunks(MAX_XPATH_CLAUSES_PER_QUERY)
        .map(|chunk| {
            let expr = chunk
                .iter()
                .map(EventIdPattern::to_xpath_clause)
                .collect::<Vec<_>>()
                .join(" or ");
            match &time_clause {
                Some(tc) => format!("*[System[({expr}) and {tc}]]"),
                None => format!("*[System[({expr})]]"),
            }
        })
        .collect()
}

/// Швидко перевіряє, чи повертає Windows `ERROR_ACCESS_DENIED` при спробі відкрити журнал.
/// Використовується перед запитом, щоб миттєво запросити права адміністратора (UAC).
pub fn channel_requires_elevation(channel: &str) -> bool {
    let channel_w = to_wide_null(channel);
    let query_w = to_wide_null("*");
    let raw_query = unsafe {
        EvtQuery(
            0,
            channel_w.as_ptr(),
            query_w.as_ptr(),
            (EvtQueryChannelPath | EvtQueryReverseDirection) as u32,
        )
    };
    if let Some(_handle) = EvtHandle::new(raw_query) {
        false
    } else {
        unsafe { GetLastError() == ERROR_ACCESS_DENIED }
    }
}

/// Повертає перелік журналів зі списку запиту, для яких потрібні права адміністратора.
pub fn find_access_denied_channels(specs: &[LogQuerySpec]) -> Vec<String> {
    specs
        .iter()
        .filter(|s| channel_requires_elevation(&s.channel))
        .map(|s| s.channel.clone())
        .collect()
}

/// Виконує запит до всіх вказаних журналів Windows Event Log.
pub fn query_logs(specs: &[LogQuerySpec], cancel: &Arc<AtomicBool>) -> QueryResult {
    let started = Instant::now();
    let mut all_events = Vec::new();
    let mut warnings = Vec::new();
    let mut per_channel_counts: HashMap<String, usize> = HashMap::new();
    let mut publisher_cache: HashMap<String, Option<EvtHandle>> = HashMap::new();
    let mut cancelled = false;

    for spec in specs {
        if cancel.load(Ordering::Relaxed) {
            cancelled = true;
            break;
        }

        match query_single_channel(spec, cancel, &mut publisher_cache) {
            Ok(mut channel_events) => {
                per_channel_counts.insert(spec.channel.clone(), channel_events.len());
                all_events.append(&mut channel_events);
            }
            Err((err_code, err_msg)) => {
                per_channel_counts.insert(spec.channel.clone(), 0);
                warnings.push(LogWarning {
                    channel: spec.channel.clone(),
                    message: err_msg,
                    access_denied: err_code == ERROR_ACCESS_DENIED,
                });
            }
        }
    }

    // Глобальне сортування за часом (найновіші події зверху)
    all_events.sort_by(|a, b| {
        b.timestamp_utc_ms
            .cmp(&a.timestamp_utc_ms)
            .then_with(|| b.record_id.cmp(&a.record_id))
    });

    QueryResult {
        events: all_events,
        warnings,
        per_channel_counts,
        elapsed_ms: started.elapsed().as_millis(),
        cancelled,
    }
}

fn query_single_channel(
    spec: &LogQuerySpec,
    cancel: &Arc<AtomicBool>,
    publisher_cache: &mut HashMap<String, Option<EvtHandle>>,
) -> Result<Vec<EventRecord>, (u32, String)> {
    let xpaths = build_xpath_queries(&spec.patterns, spec.date_range.as_ref());
    let channel_w = to_wide_null(&spec.channel);
    let mut seen_record_ids: HashSet<u64> = HashSet::new();
    let mut results: Vec<EventRecord> = Vec::new();
    let mut xml_buf: Vec<u16> = vec![0u16; 8192];
    let mut msg_buf: Vec<u16> = vec![0u16; 4096];

    for xpath in &xpaths {
        if cancel.load(Ordering::Relaxed) {
            break;
        }

        let xpath_w = to_wide_null(xpath);
        let raw_query = unsafe {
            EvtQuery(
                0,
                channel_w.as_ptr(),
                xpath_w.as_ptr(),
                (EvtQueryChannelPath | EvtQueryReverseDirection) as u32,
            )
        };

        let Some(query_handle) = EvtHandle::new(raw_query) else {
            let err = unsafe { GetLastError() };
            return Err((err, win32_error_message_uk(err)));
        };

        let mut chunk_collected = 0usize;
        let mut raw_events = [0isize; EVT_NEXT_BATCH_SIZE];

        while spec.max_events.is_none_or(|limit| chunk_collected < limit)
            && !cancel.load(Ordering::Relaxed)
        {
            let to_fetch = match spec.max_events {
                Some(limit) => (limit - chunk_collected).min(EVT_NEXT_BATCH_SIZE),
                None => EVT_NEXT_BATCH_SIZE,
            } as u32;
            let mut returned: u32 = 0;

            let ok = unsafe {
                EvtNext(
                    query_handle.raw(),
                    to_fetch,
                    raw_events.as_mut_ptr(),
                    5000,
                    0,
                    &mut returned,
                )
            };

            if ok == 0 {
                let err = unsafe { GetLastError() };
                if err == ERROR_NO_MORE_ITEMS {
                    break;
                }
                break;
            }

            if returned == 0 {
                break;
            }

            for &raw_evt in &raw_events[..returned as usize] {
                let Some(evt_handle) = EvtHandle::new(raw_evt) else {
                    continue;
                };

                if cancel.load(Ordering::Relaxed) {
                    break;
                }

                if let Some(xml) = render_event_xml(evt_handle.raw(), &mut xml_buf) {
                    let mut record = parse_event_xml(&xml, &spec.channel);
                    if seen_record_ids.insert(record.record_id) {
                        let formatted = format_event_message(
                            evt_handle.raw(),
                            &record.provider,
                            publisher_cache,
                            &mut msg_buf,
                        );
                        record.message = build_final_message(formatted, &record.event_data);
                        record.message_preview = make_preview(&record.message);
                        results.push(record);
                        chunk_collected += 1;
                    }
                }
            }
        }
    }

    results.sort_by(|a, b| {
        b.timestamp_utc_ms
            .cmp(&a.timestamp_utc_ms)
            .then_with(|| b.record_id.cmp(&a.record_id))
    });
    if let Some(limit) = spec.max_events {
        results.truncate(limit);
    }

    Ok(results)
}

fn render_event_xml(event_handle: EVT_HANDLE, buf: &mut Vec<u16>) -> Option<String> {
    let mut buffer_used_bytes: u32 = 0;
    let mut property_count: u32 = 0;

    let ok = unsafe {
        EvtRender(
            0,
            event_handle,
            EvtRenderEventXml as u32,
            (buf.len() * 2) as u32,
            buf.as_mut_ptr() as *mut c_void,
            &mut buffer_used_bytes,
            &mut property_count,
        )
    };

    if ok == 0 {
        let err = unsafe { GetLastError() };
        if err != ERROR_INSUFFICIENT_BUFFER {
            return None;
        }
        let needed_u16 = (buffer_used_bytes as usize).div_ceil(2) + 1;
        buf.resize(needed_u16, 0);

        let ok_retry = unsafe {
            EvtRender(
                0,
                event_handle,
                EvtRenderEventXml as u32,
                (buf.len() * 2) as u32,
                buf.as_mut_ptr() as *mut c_void,
                &mut buffer_used_bytes,
                &mut property_count,
            )
        };
        if ok_retry == 0 {
            return None;
        }
    }

    let u16_count = ((buffer_used_bytes as usize) / 2).min(buf.len());
    Some(wide_slice_to_string(&buf[..u16_count]))
}

fn format_event_message(
    event_handle: EVT_HANDLE,
    provider: &str,
    publisher_cache: &mut HashMap<String, Option<EvtHandle>>,
    buf: &mut Vec<u16>,
) -> Option<String> {
    if provider.is_empty() {
        return None;
    }

    let pub_handle_opt = publisher_cache
        .entry(provider.to_string())
        .or_insert_with(|| {
            let provider_w = to_wide_null(provider);
            let h = unsafe {
                EvtOpenPublisherMetadata(0, provider_w.as_ptr(), ptr::null(), 0, 0)
            };
            EvtHandle::new(h)
        });

    let pub_handle = pub_handle_opt.as_ref()?.raw();

    let mut used_chars: u32 = 0;
    let ok = unsafe {
        EvtFormatMessage(
            pub_handle,
            event_handle,
            0,
            0,
            ptr::null(),
            EvtFormatMessageEvent as u32,
            buf.len() as u32,
            buf.as_mut_ptr(),
            &mut used_chars,
        )
    };

    if ok == 0 {
        let err = unsafe { GetLastError() };
        if err != ERROR_INSUFFICIENT_BUFFER {
            return None;
        }
        buf.resize(used_chars as usize + 1, 0);
        let ok_retry = unsafe {
            EvtFormatMessage(
                pub_handle,
                event_handle,
                0,
                0,
                ptr::null(),
                EvtFormatMessageEvent as u32,
                buf.len() as u32,
                buf.as_mut_ptr(),
                &mut used_chars,
            )
        };
        if ok_retry == 0 {
            return None;
        }
    }

    let count = (used_chars as usize).min(buf.len());
    let text = wide_slice_to_string(&buf[..count]).trim().to_string();
    if text.is_empty() { None } else { Some(text) }
}

fn build_final_message(formatted: Option<String>, event_data: &[(String, String)]) -> String {
    if let Some(msg) = formatted {
        return msg;
    }
    if !event_data.is_empty() {
        return event_data
            .iter()
            .map(|(k, v)| {
                if k.is_empty() {
                    v.clone()
                } else {
                    format!("{k}: {v}")
                }
            })
            .collect::<Vec<_>>()
            .join(" | ");
    }
    "(Опис події недоступний — перегляньте вкладку XML)".to_string()
}

fn make_preview(msg: &str) -> String {
    let mut preview = String::with_capacity(msg.len().min(220));
    let mut last_was_space = false;
    for ch in msg.chars() {
        if ch.is_whitespace() {
            if !last_was_space && !preview.is_empty() {
                preview.push(' ');
                last_was_space = true;
            }
        } else {
            preview.push(ch);
            last_was_space = false;
        }
        if preview.len() >= 220 {
            preview.push('…');
            break;
        }
    }
    preview.trim().to_string()
}

/// Парсить XML-рядок події Windows (`EvtRenderEventXml`) у структурований `EventRecord`.
pub fn parse_event_xml(xml: &str, fallback_channel: &str) -> EventRecord {
    let mut reader = Reader::from_str(xml);

    let mut event_id: u32 = 0;
    let mut record_id: u64 = 0;
    let mut raw_level: u8 = 4;
    let mut provider = String::new();
    let mut channel = fallback_channel.to_string();
    let mut computer = String::new();
    let mut user_sid = String::new();
    let mut task = String::new();
    let mut opcode = String::new();
    let mut keywords = String::new();
    let mut time_utc_iso = String::new();
    let mut event_data: Vec<(String, String)> = Vec::new();

    let mut path_stack: Vec<String> = Vec::new();
    let mut current_data_name: Option<String> = None;
    let mut current_text = String::new();

    let xml_ver = quick_xml::XmlVersion::default();

    loop {
        match reader.read_event() {
            Ok(XmlEvent::Start(e)) => {
                let tag = e.local_name().as_ref().to_owned();
                current_text.clear();

                if tag == "Provider" {
                    for attr in e.attributes().flatten() {
                        if attr.key.local_name().as_ref() == "Name" {
                            if let Ok(val) = attr.normalized_value(xml_ver) {
                                provider = val.into_owned();
                            }
                        }
                    }
                } else if tag == "TimeCreated" {
                    for attr in e.attributes().flatten() {
                        if attr.key.local_name().as_ref() == "SystemTime" {
                            if let Ok(val) = attr.normalized_value(xml_ver) {
                                time_utc_iso = val.into_owned();
                            }
                        }
                    }
                } else if tag == "Security" {
                    for attr in e.attributes().flatten() {
                        if attr.key.local_name().as_ref() == "UserID" {
                            if let Ok(val) = attr.normalized_value(xml_ver) {
                                user_sid = val.into_owned();
                            }
                        }
                    }
                } else if tag == "Data" && path_stack.iter().any(|t| t == "EventData") {
                    current_data_name = None;
                    for attr in e.attributes().flatten() {
                        if attr.key.local_name().as_ref() == "Name" {
                            if let Ok(val) = attr.normalized_value(xml_ver) {
                                current_data_name = Some(val.into_owned());
                            }
                        }
                    }
                }

                path_stack.push(tag);
            }
            Ok(XmlEvent::Empty(e)) => {
                let local_name = e.local_name();
                let tag = local_name.as_ref();
                if tag == "Provider" {
                    for attr in e.attributes().flatten() {
                        if attr.key.local_name().as_ref() == "Name" {
                            if let Ok(val) = attr.normalized_value(xml_ver) {
                                provider = val.into_owned();
                            }
                        }
                    }
                } else if tag == "TimeCreated" {
                    for attr in e.attributes().flatten() {
                        if attr.key.local_name().as_ref() == "SystemTime" {
                            if let Ok(val) = attr.normalized_value(xml_ver) {
                                time_utc_iso = val.into_owned();
                            }
                        }
                    }
                } else if tag == "Security" {
                    for attr in e.attributes().flatten() {
                        if attr.key.local_name().as_ref() == "UserID" {
                            if let Ok(val) = attr.normalized_value(xml_ver) {
                                user_sid = val.into_owned();
                            }
                        }
                    }
                }
            }
            Ok(XmlEvent::Text(e)) => {
                let raw: &str = e.as_ref();
                current_text.push_str(raw);
            }
            Ok(XmlEvent::GeneralRef(e)) => {
                if let Ok(Some(ch)) = e.resolve_char_ref() {
                    current_text.push(ch);
                } else {
                    match e.as_ref() {
                        "amp" => current_text.push('&'),
                        "lt" => current_text.push('<'),
                        "gt" => current_text.push('>'),
                        "quot" => current_text.push('"'),
                        "apos" => current_text.push('\''),
                        other => {
                            current_text.push('&');
                            current_text.push_str(other);
                            current_text.push(';');
                        }
                    }
                }
            }
            Ok(XmlEvent::CData(e)) => {
                let raw: &str = e.as_ref();
                current_text.push_str(raw);
            }
            Ok(XmlEvent::End(_)) => {
                if let Some(tag) = path_stack.pop() {
                    let val = current_text.trim().to_string();
                    let in_system = path_stack.iter().any(|t| t == "System");
                    let in_event_data = path_stack.iter().any(|t| t == "EventData");
                    let in_user_data = path_stack.iter().any(|t| t == "UserData");

                    if in_system {
                        match tag.as_str() {
                            "EventID" => {
                                if let Ok(v) = val.parse::<u32>() {
                                    event_id = v;
                                }
                            }
                            "EventRecordID" => {
                                if let Ok(v) = val.parse::<u64>() {
                                    record_id = v;
                                }
                            }
                            "Level" => {
                                if let Ok(v) = val.parse::<u8>() {
                                    raw_level = v;
                                }
                            }
                            "Channel" if !val.is_empty() => channel = val,
                            "Computer" if !val.is_empty() => computer = val,
                            "Task" => task = val,
                            "Opcode" => opcode = val,
                            "Keywords" => keywords = val,
                            _ => {}
                        }
                    } else if in_event_data && tag == "Data" {
                        let key = current_data_name.take().unwrap_or_default();
                        if !val.is_empty() || !key.is_empty() {
                            event_data.push((key, val));
                        }
                    } else if in_user_data && !val.is_empty() {
                        event_data.push((tag, val));
                    }
                }
                current_text.clear();
            }
            Ok(XmlEvent::Eof) | Err(_) => break,
            _ => {}
        }
    }

    let (timestamp_utc_ms, time_local) = parse_system_time(&time_utc_iso);

    EventRecord {
        record_id,
        event_id,
        channel,
        provider,
        computer,
        user_sid,
        level: EventLevel::from_raw(raw_level),
        raw_level,
        task,
        opcode,
        keywords,
        timestamp_utc_ms,
        time_local,
        time_utc_iso,
        message: String::new(),
        message_preview: String::new(),
        event_data,
        raw_xml: xml.to_string(),
    }
}

fn parse_system_time(iso: &str) -> (i64, String) {
    if let Ok(dt) = DateTime::parse_from_rfc3339(iso) {
        let utc_dt: DateTime<Utc> = dt.with_timezone(&Utc);
        let local_dt: DateTime<Local> = utc_dt.with_timezone(&Local);
        return (
            utc_dt.timestamp_millis(),
            local_dt.format("%Y-%m-%d %H:%M:%S").to_string(),
        );
    }
    (0, iso.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_windows_event_xml_correctly() {
        let sample = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
            <System>
                <Provider Name='EventLog'/>
                <EventID Qualifiers='32768'>6005</EventID>
                <Level>4</Level>
                <Task>0</Task>
                <Opcode>0</Opcode>
                <Keywords>0x80000000000000</Keywords>
                <TimeCreated SystemTime='2026-12-27T12:15:30.1234567Z'/>
                <EventRecordID>123456</EventRecordID>
                <Channel>System</Channel>
                <Computer>WORKSTATION-11</Computer>
                <Security UserID='S-1-5-18'/>
            </System>
            <EventData>
                <Data Name='ServiceName'>EventLog</Data>
                <Data Name='Status'>Running &amp; OK</Data>
            </EventData>
        </Event>"#;

        let rec = parse_event_xml(sample, "Fallback");
        assert_eq!(rec.event_id, 6005);
        assert_eq!(rec.record_id, 123456);
        assert_eq!(rec.provider, "EventLog");
        assert_eq!(rec.channel, "System");
        assert_eq!(rec.computer, "WORKSTATION-11");
        assert_eq!(rec.user_sid, "S-1-5-18");
        assert_eq!(rec.level, EventLevel::Information);
        assert!(rec.timestamp_utc_ms > 0);
        assert_eq!(
            rec.event_data,
            vec![
                ("ServiceName".to_string(), "EventLog".to_string()),
                ("Status".to_string(), "Running & OK".to_string()),
            ]
        );
    }

    #[test]
    fn chunks_large_xpath_queries() {
        let patterns: Vec<EventIdPattern> = (1..=35).map(EventIdPattern::Single).collect();
        let queries = build_xpath_queries(&patterns, None);
        assert_eq!(queries.len(), 3);
        assert!(queries[0].starts_with("*[System[(EventID=1 or "));

        let range = crate::config::parse_date_range_local("01.12.2026", "31.12.2026").unwrap();
        let dated = build_xpath_queries(&[EventIdPattern::Single(6005)], Some(&range));
        assert_eq!(dated.len(), 1);
        assert!(dated[0].contains("EventID=6005"));
        assert!(dated[0].contains("TimeCreated[@SystemTime>='"));
    }

    #[test]
    fn enumerates_real_windows_channels() {
        let channels = enumerate_local_channels().expect("should enumerate Windows channels");
        assert!(!channels.is_empty());
        assert!(channels.iter().any(|c| c.eq_ignore_ascii_case("System")));
        assert!(channels.iter().any(|c| c.eq_ignore_ascii_case("Application")));
    }

    #[test]
    fn queries_real_system_event_log() {
        let cancel = Arc::new(AtomicBool::new(false));
        let spec = LogQuerySpec {
            channel: "System".to_string(),
            patterns: vec![],
            max_events: Some(5),
            date_range: None,
        };
        let res = query_logs(&[spec], &cancel);
        assert!(res.warnings.is_empty(), "Unexpected warnings: {:?}", res.warnings);
        assert!(!res.events.is_empty(), "Expected at least 1 event in System log");
        assert!(res.events.len() <= 5);
        assert!(!res.events[0].message.is_empty());
        assert!(!res.events[0].time_local.is_empty());
    }

    #[test]
    fn queries_real_system_event_log_with_date_range() {
        let cancel = Arc::new(AtomicBool::new(false));
        let today = Local::now().date_naive();
        let week_ago = today - chrono::Duration::days(7);
        let range = crate::config::parse_date_range_local(
            &week_ago.format("%d.%m.%Y").to_string(),
            &today.format("%d.%m.%Y").to_string(),
        )
        .unwrap();
        let spec = LogQuerySpec {
            channel: "System".to_string(),
            patterns: vec![],
            max_events: Some(10),
            date_range: Some(range.clone()),
        };
        let res = query_logs(&[spec], &cancel);
        assert!(
            res.warnings.is_empty(),
            "XPath date range query failed: {:?}",
            res.warnings
        );
        for ev in &res.events {
            assert!(
                ev.timestamp_utc_ms >= range.start_utc_ms
                    && ev.timestamp_utc_ms <= range.end_utc_ms,
                "Event timestamp outside requested date range"
            );
        }
    }

    #[test]
    fn probes_system_channel_accessibility() {
        assert!(
            !channel_requires_elevation("System"),
            "System channel should not report access denied"
        );
    }
}
