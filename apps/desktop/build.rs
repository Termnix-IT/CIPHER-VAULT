// Every command the screen may call is listed here, so Tauri refuses any command that no
// capability in tauri.conf.json grants. Without the list, all commands would be open to every window.
const COMMANDS: &[&str] = &[
    "vault_status",
    "vault_activity",
    "vault_setup",
    "vault_unlock",
    "hello_status",
    "hello_unlock",
    "hello_enable",
    "hello_set_max_age",
    "hello_disable",
    "vault_lock",
    "vault_maintenance",
    "recovery_key_prepare",
    "recovery_key_confirm",
    "recovery_key_cancel",
    "recovery_key_save",
    "recovery_key_disable",
    "vault_recover",
    "entries_list",
    "entries_get",
    "entries_create",
    "entries_update",
    "entries_delete",
    "entries_set_group",
    "entry_icon_set",
    "entry_favorite_set",
    "entry_use_record",
    "entry_url_open",
    "entry_login_id_drag",
    "entry_password_drag",
    "settings_password_drag_set",
    "language_get",
    "language_set",
    "settings_auto_lock_set",
    "settings_global_shortcut_get",
    "settings_global_shortcut_set",
    "settings_desktop_get",
    "settings_desktop_set",
    "app_quit",
    "password_generate",
    "backup_export",
    "backup_restore",
    "vault_audit",
    "clipboard_write",
    "update_state",
    "update_check",
    "update_download",
    "update_install",
    "update_open_releases",
    "window_set_compact",
    "window_set_always_on_top",
];

fn main() {
    // tauri.conf.json takes the version from here, but Tauri only watches tauri.conf.json itself. Without
    // this line, a release that changes nothing but the version keeps the previous one in the exe.
    println!("cargo:rerun-if-changed=../../package.json");
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(tauri_build::AppManifest::new().commands(COMMANDS)))
        .expect("the Tauri build step failed");
}
