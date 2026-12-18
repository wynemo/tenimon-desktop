pub mod backend;
pub mod keyboard;
pub mod logging;
pub mod mosh;
pub mod mouse;
pub mod native_ssh;
pub mod paste;
pub mod screen_share;
pub mod settings;
pub mod shell_directory;
pub mod ssh;
pub mod theme;
pub mod update;
pub mod vnc;

#[cfg(target_os = "macos")]
pub mod macos_bundle;

pub fn installed_executable() -> std::io::Result<std::path::PathBuf> {
    let path = std::env::current_exe()?;
    #[cfg(target_os = "macos")]
    if let Some(original) = macos_bundle::original(&path) {
        return Ok(original);
    }
    Ok(path)
}
