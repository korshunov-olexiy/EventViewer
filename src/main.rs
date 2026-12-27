#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod config;
mod elevation;
mod event_log;
mod html_export;

use eframe::egui;
use std::sync::Arc;

fn configure_windows_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();

    // Завантажуємо системні шрифти Windows 11 для чіткого відображення української кирилиці
    let proportional_candidates = [
        r"C:\Windows\Fonts\segoeui.ttf",
        r"C:\Windows\Fonts\arial.ttf",
        r"C:\Windows\Fonts\tahoma.ttf",
    ];
    for path in proportional_candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts
                .font_data
                .insert("win_ui".to_owned(), Arc::new(egui::FontData::from_owned(bytes)));
            if let Some(family) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
                family.insert(0, "win_ui".to_owned());
            }
            break;
        }
    }

    let mono_candidates = [
        r"C:\Windows\Fonts\consola.ttf",
        r"C:\Windows\Fonts\cour.ttf",
    ];
    for path in mono_candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts.font_data.insert(
                "win_mono".to_owned(),
                Arc::new(egui::FontData::from_owned(bytes)),
            );
            if let Some(family) = fonts.families.get_mut(&egui::FontFamily::Monospace) {
                family.insert(0, "win_mono".to_owned());
            }
            break;
        }
    }

    ctx.set_fonts(fonts);
}

fn main() -> eframe::Result {
    let is_elevated = elevation::is_process_elevated();
    let handoff = elevation::parse_restore_state_arg()
        .and_then(|path| elevation::take_handoff_state(&path).ok());

    let window_title = if is_elevated {
        "EventViewer (Адміністратор)"
    } else {
        "EventViewer"
    };

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(window_title)
            .with_inner_size([1380.0, 860.0])
            .with_min_inner_size([920.0, 600.0]),
        ..Default::default()
    };

    eframe::run_native(
        "EventViewer",
        options,
        Box::new(move |cc| {
            configure_windows_fonts(&cc.egui_ctx);
            Ok(Box::new(app::EventViewerApp::new(
                &cc.egui_ctx,
                handoff,
                is_elevated,
            )))
        }),
    )
}
