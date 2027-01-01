#[path = "src/commands.rs"]
mod commands;

fn main() {
    println!("cargo:rerun-if-changed=src/commands.rs");
    let manifest = tauri_build::AppManifest::new().commands(commands::COMMANDS);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(manifest)).expect("the app's build settings");
}
