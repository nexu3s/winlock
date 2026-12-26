#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    winlock_ui_tauri_lib::run();
}
