use crate::config::AppConfig;
use crate::event_log::{EventLevel, EventRecord};
use chrono::Local;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

pub struct ExportMetadata {
    pub computer_name: String,
    pub config_path: String,
    pub scope_label: String,
    pub active_filters_summary: String,
    pub search_query: String,
    pub total_loaded: usize,
}

pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn generate_html_report(
    events: &[&EventRecord],
    config: &AppConfig,
    meta: &ExportMetadata,
) -> String {
    let generated_at = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();

    let mut count_critical = 0usize;
    let mut count_error = 0usize;
    let mut count_warning = 0usize;
    let mut count_info = 0usize;
    let mut channels_set: BTreeSet<&str> = BTreeSet::new();

    for ev in events {
        channels_set.insert(&ev.channel);
        match ev.level {
            EventLevel::Critical => count_critical += 1,
            EventLevel::Error => count_error += 1,
            EventLevel::Warning => count_warning += 1,
            EventLevel::Information | EventLevel::Verbose => count_info += 1,
        }
    }

    let mut channel_options = String::new();
    for ch in &channels_set {
        let esc = escape_html(ch);
        channel_options.push_str(&format!("<option value=\"{esc}\">{esc}</option>"));
    }

    let mut rows_html = String::with_capacity(events.len() * 512);
    for (idx, ev) in events.iter().enumerate() {
        let configured_name = config
            .find_event_name(&ev.channel, ev.event_id)
            .map(|n| format!("<div class=\"evt-name\">{}</div>", escape_html(n)))
            .unwrap_or_default();

        let data_rows = if ev.event_data.is_empty() {
            String::new()
        } else {
            let mut tbl = String::from("<div class=\"detail-subtitle\">Параметри EventData</div><table class=\"kv-table\">");
            for (k, v) in &ev.event_data {
                let k_disp = if k.is_empty() { "Data" } else { k.as_str() };
                tbl.push_str(&format!(
                    "<tr><th>{}</th><td>{}</td></tr>",
                    escape_html(k_disp),
                    escape_html(v)
                ));
            }
            tbl.push_str("</table>");
            tbl
        };

        let ch_esc = escape_html(&ev.channel);
        let lvl_cls = ev.level.css_class();
        let lvl_lbl = ev.level.label_uk();
        let search_blob = escape_html(
            &format!(
                "{} {} {} {} {} {} {}",
                ev.time_local,
                ev.channel,
                ev.event_id,
                ev.provider,
                ev.computer,
                ev.message,
                config.find_event_name(&ev.channel, ev.event_id).unwrap_or("")
            )
            .to_lowercase(),
        );

        rows_html.push_str(&format!(
            r#"<tr class="event-row" data-idx="{idx}" data-channel="{ch_esc}" data-level="{lvl_cls}" data-search="{search_blob}">
  <td class="col-time">{time}</td>
  <td class="col-level"><span class="badge {lvl_cls}">{lvl_lbl}</span></td>
  <td class="col-channel">{ch_esc}</td>
  <td class="col-id"><strong>{id}</strong>{configured_name}</td>
  <td class="col-provider">{provider}</td>
  <td class="col-msg">
    <div class="msg-text">{msg}</div>
    <details class="xml-details">
      <summary>Деталі та XML (Record #{rec_id})</summary>
      <div class="detail-box">
        <div class="detail-meta">
          <span><strong>Комп'ютер:</strong> {comp}</span>
          <span><strong>UTC:</strong> {utc}</span>
          <span><strong>Користувач (SID):</strong> {sid}</span>
          <span><strong>Record ID:</strong> {rec_id}</span>
        </div>
        {data_rows}
        <div class="detail-subtitle">Сирий XML</div>
        <pre class="xml-pre">{xml}</pre>
      </div>
    </details>
  </td>
</tr>
"#,
            idx = idx,
            ch_esc = ch_esc,
            lvl_cls = lvl_cls,
            lvl_lbl = lvl_lbl,
            search_blob = search_blob,
            time = escape_html(&ev.time_local),
            id = ev.event_id,
            configured_name = configured_name,
            provider = escape_html(&ev.provider),
            msg = escape_html(&ev.message).replace('\n', "<br>"),
            rec_id = ev.record_id,
            comp = escape_html(&ev.computer),
            utc = escape_html(&ev.time_utc_iso),
            sid = if ev.user_sid.is_empty() {
                "—".to_string()
            } else {
                escape_html(&ev.user_sid)
            },
            data_rows = data_rows,
            xml = escape_html(&ev.raw_xml),
        ));
    }

    let search_meta = if meta.search_query.trim().is_empty() {
        "—".to_string()
    } else {
        escape_html(&meta.search_query)
    };

    format!(
        r#"<!DOCTYPE html>
<html lang="uk">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>EventViewer — Звіт журналів подій Windows</title>
<style>
  :root {{
    --bg: #f4f6f9;
    --card: #ffffff;
    --border: #dce2ea;
    --text: #1e293b;
    --muted: #64748b;
    --accent: #0f6cbd;
    --critical: #991b1b;
    --critical-bg: #fee2e2;
    --error: #dc2626;
    --error-bg: #fef2f2;
    --warning: #b45309;
    --warning-bg: #fef3c7;
    --info: #1d4ed8;
    --info-bg: #dbeafe;
    --verbose: #475569;
    --verbose-bg: #e2e8f0;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 24px;
    font-family: "Segoe UI", system-ui, -apple-system, sans-serif;
    background: var(--bg);
    color: var(--text);
    font-size: 14px;
    line-height: 1.45;
  }}
  .container {{ max-width: 1680px; margin: 0 auto; }}
  .header {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 20px 24px;
    margin-bottom: 16px;
    box-shadow: 0 1px 3px rgba(15, 23, 42, 0.05);
  }}
  .header h1 {{
    margin: 0 0 8px 0;
    font-size: 22px;
    color: var(--accent);
  }}
  .meta-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
    gap: 8px 18px;
    font-size: 13px;
    color: var(--muted);
  }}
  .meta-grid strong {{ color: var(--text); }}
  .kpi-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
    gap: 12px;
    margin-bottom: 16px;
  }}
  .kpi {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px 18px;
  }}
  .kpi-label {{ font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.03em; }}
  .kpi-value {{ font-size: 26px; font-weight: 700; margin-top: 4px; }}
  .kpi-critical .kpi-value {{ color: var(--critical); }}
  .kpi-error .kpi-value {{ color: var(--error); }}
  .kpi-warning .kpi-value {{ color: var(--warning); }}
  .kpi-info .kpi-value {{ color: var(--info); }}
  .toolbar {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px 16px;
    margin-bottom: 14px;
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: center;
  }}
  .toolbar input, .toolbar select {{
    padding: 7px 11px;
    border: 1px solid var(--border);
    border-radius: 6px;
    font-family: inherit;
    font-size: 13px;
    background: #fff;
  }}
  .toolbar input {{ flex: 1 1 280px; }}
  .toolbar .counter {{ margin-left: auto; font-size: 13px; color: var(--muted); font-weight: 600; }}
  .table-wrap {{
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow: hidden;
    box-shadow: 0 1px 3px rgba(15, 23, 42, 0.05);
  }}
  table.events {{
    width: 100%;
    border-collapse: collapse;
    table-layout: auto;
  }}
  table.events thead th {{
    background: #f8fafc;
    border-bottom: 2px solid var(--border);
    padding: 10px 12px;
    text-align: left;
    font-size: 12px;
    text-transform: uppercase;
    letter-spacing: 0.03em;
    color: var(--muted);
    position: sticky;
    top: 0;
  }}
  table.events tbody td {{
    padding: 9px 12px;
    border-bottom: 1px solid #edf2f7;
    vertical-align: top;
  }}
  table.events tbody tr:hover {{ background: #f8fbff; }}
  .col-time {{ white-space: nowrap; font-variant-numeric: tabular-nums; width: 155px; }}
  .col-level {{ white-space: nowrap; width: 115px; }}
  .col-channel {{ width: 165px; word-break: break-word; font-weight: 500; }}
  .col-id {{ width: 145px; }}
  .col-provider {{ width: 190px; word-break: break-word; color: #334155; }}
  .evt-name {{ font-size: 11.5px; color: var(--muted); margin-top: 2px; }}
  .badge {{
    display: inline-block;
    padding: 2px 9px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 600;
  }}
  .badge.lvl-critical {{ color: var(--critical); background: var(--critical-bg); }}
  .badge.lvl-error {{ color: var(--error); background: var(--error-bg); }}
  .badge.lvl-warning {{ color: var(--warning); background: var(--warning-bg); }}
  .badge.lvl-info {{ color: var(--info); background: var(--info-bg); }}
  .badge.lvl-verbose {{ color: var(--verbose); background: var(--verbose-bg); }}
  .msg-text {{ word-break: break-word; }}
  details.xml-details {{ margin-top: 6px; }}
  details.xml-details summary {{
    cursor: pointer;
    font-size: 12px;
    color: var(--accent);
    user-select: none;
  }}
  .detail-box {{
    margin-top: 8px;
    padding: 10px 12px;
    background: #f8fafc;
    border: 1px solid var(--border);
    border-radius: 6px;
  }}
  .detail-meta {{
    display: flex;
    flex-wrap: wrap;
    gap: 8px 18px;
    font-size: 12px;
    margin-bottom: 8px;
  }}
  .detail-subtitle {{
    font-size: 12px;
    font-weight: 600;
    color: var(--muted);
    margin: 8px 0 4px 0;
  }}
  .kv-table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 12px;
    margin-bottom: 6px;
  }}
  .kv-table th, .kv-table td {{
    border: 1px solid var(--border);
    padding: 4px 8px;
    text-align: left;
    word-break: break-word;
  }}
  .kv-table th {{ width: 220px; background: #f1f5f9; }}
  .xml-pre {{
    margin: 0;
    padding: 8px 10px;
    background: #0f172a;
    color: #e2e8f0;
    border-radius: 6px;
    overflow-x: auto;
    font-family: Consolas, "Courier New", monospace;
    font-size: 11.5px;
    white-space: pre-wrap;
    word-break: break-all;
  }}
  .empty {{ padding: 36px; text-align: center; color: var(--muted); }}
  @media print {{
    body {{ background: #fff; padding: 0; }}
    .toolbar {{ display: none; }}
    .header, .kpi, .table-wrap {{ box-shadow: none; }}
  }}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <h1>EventViewer — Звіт системних журналів Windows</h1>
    <div class="meta-grid">
      <div><strong>Сформовано:</strong> {generated_at}</div>
      <div><strong>Комп'ютер:</strong> {computer_name}</div>
      <div><strong>Область перегляду:</strong> {scope_label}</div>
      <div><strong>Файл конфігурації:</strong> {config_path}</div>
      <div><strong>Текстовий фільтр:</strong> {search_meta}</div>
      <div><strong>Фільтри журналів і кодів:</strong> {active_filters}</div>
    </div>
  </div>

  <div class="kpi-grid">
    <div class="kpi"><div class="kpi-label">Експортовано подій</div><div class="kpi-value">{total_exported}</div></div>
    <div class="kpi kpi-critical"><div class="kpi-label">Критичні</div><div class="kpi-value">{count_critical}</div></div>
    <div class="kpi kpi-error"><div class="kpi-label">Помилки</div><div class="kpi-value">{count_error}</div></div>
    <div class="kpi kpi-warning"><div class="kpi-label">Попередження</div><div class="kpi-value">{count_warning}</div></div>
    <div class="kpi kpi-info"><div class="kpi-label">Інформація / Інші</div><div class="kpi-value">{count_info}</div></div>
  </div>

  <div class="toolbar">
    <input id="q" type="search" placeholder="Швидкий пошук у звіті (код, джерело, повідомлення)...">
    <select id="fChannel">
      <option value="">Усі журнали</option>
      {channel_options}
    </select>
    <select id="fLevel">
      <option value="">Усі рівні</option>
      <option value="lvl-critical">Критична</option>
      <option value="lvl-error">Помилка</option>
      <option value="lvl-warning">Попередження</option>
      <option value="lvl-info">Інформація</option>
      <option value="lvl-verbose">Детально</option>
    </select>
    <div class="counter" id="visCount">Показано: {total_exported} / {total_exported} (усього завантажено: {total_loaded})</div>
  </div>

  <div class="table-wrap">
    {table_body}
  </div>
</div>

<script>
(function() {{
  const q = document.getElementById('q');
  const fChannel = document.getElementById('fChannel');
  const fLevel = document.getElementById('fLevel');
  const visCount = document.getElementById('visCount');
  const rows = Array.from(document.querySelectorAll('tr.event-row'));
  const total = rows.length;

  function applyFilters() {{
    const term = (q.value || '').trim().toLowerCase();
    const ch = fChannel.value;
    const lvl = fLevel.value;
    let visible = 0;
    for (const r of rows) {{
      const okCh = !ch || r.dataset.channel === ch;
      const okLvl = !lvl || r.dataset.level === lvl;
      const okTerm = !term || (r.dataset.search || '').includes(term);
      const show = okCh && okLvl && okTerm;
      r.style.display = show ? '' : 'none';
      if (show) visible++;
    }}
    visCount.textContent = `Показано: ${{visible}} / ${{total}} (усього завантажено: {total_loaded})`;
  }}

  q.addEventListener('input', applyFilters);
  fChannel.addEventListener('change', applyFilters);
  fLevel.addEventListener('change', applyFilters);
}})();
</script>
</body>
</html>
"#,
        generated_at = escape_html(&generated_at),
        computer_name = escape_html(&meta.computer_name),
        scope_label = escape_html(&meta.scope_label),
        config_path = escape_html(&meta.config_path),
        search_meta = search_meta,
        active_filters = escape_html(&meta.active_filters_summary),
        total_exported = events.len(),
        total_loaded = meta.total_loaded,
        count_critical = count_critical,
        count_error = count_error,
        count_warning = count_warning,
        count_info = count_info,
        channel_options = channel_options,
        table_body = if events.is_empty() {
            "<div class=\"empty\">Немає подій, що відповідають поточним фільтрам.</div>".to_string()
        } else {
            format!(
                r#"<table class="events">
      <thead>
        <tr>
          <th>Час (локальний)</th>
          <th>Рівень</th>
          <th>Журнал</th>
          <th>Код події</th>
          <th>Джерело</th>
          <th>Повідомлення</th>
        </tr>
      </thead>
      <tbody>
{rows_html}      </tbody>
    </table>"#
            )
        },
    )
}

pub fn save_html_report(
    path: &Path,
    events: &[&EventRecord],
    config: &AppConfig,
    meta: &ExportMetadata,
) -> Result<(), String> {
    let html = generate_html_report(events, config, meta);
    fs::write(path, html)
        .map_err(|e| format!("Не вдалося зберегти HTML-файл '{}': {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_html_and_builds_valid_report() {
        let cfg = AppConfig::default();
        let rec = EventRecord {
            record_id: 42,
            event_id: 6005,
            channel: "System".into(),
            provider: "EventLog".into(),
            computer: "PC-TEST".into(),
            user_sid: "S-1-5-18".into(),
            level: EventLevel::Error,
            raw_level: 2,
            task: "0".into(),
            opcode: "0".into(),
            keywords: "0x0".into(),
            timestamp_utc_ms: 1700000000000,
            time_local: "2026-12-27 14:00:00".into(),
            time_utc_iso: "2026-12-27T12:00:00Z".into(),
            message: "Test <script>alert(1)</script> & \"quote\"".into(),
            message_preview: "Test".into(),
            event_data: vec![("Key".into(), "<Value>".into())],
            raw_xml: "<Event><System/></Event>".into(),
        };
        let meta = ExportMetadata {
            computer_name: "PC-TEST".into(),
            config_path: "config.json".into(),
            scope_label: "System".into(),
            active_filters_summary: "System: 6005".into(),
            search_query: String::new(),
            total_loaded: 1,
        };
        let html = generate_html_report(&[&rec], &cfg, &meta);
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("Запуск служби журналу подій Windows"));
    }
}
