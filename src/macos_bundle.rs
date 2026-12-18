//! InputMethodKit identifies an unbundled GUI by a temporary numeric ID.
//! Run the GUI in an app bundle while keeping CLI tools and updates at the
//! original installation. No Launch Services subprocess or argument rewriting.
use sha2::{Digest, Sha256};
use std::{
    env, fs, io,
    os::unix::{ffi::OsStrExt, fs::symlink, process::CommandExt},
    path::{Path, PathBuf},
    process::Command,
};

fn contents_for(exe: &Path) -> io::Result<PathBuf> {
    let base = directories::BaseDirs::new().ok_or_else(|| io::Error::other("missing cache dir"))?;
    let id = Sha256::digest(exe.as_os_str().as_bytes());
    Ok(base
        .cache_dir()
        .join("tenimon/gui")
        .join(format!("{id:x}"))
        .join("tenimon.app/Contents"))
}

pub(crate) fn original(exe: &Path) -> Option<PathBuf> {
    let contents = exe.parent()?.parent()?;
    let source = fs::read_link(contents.join("standalone")).ok()?;
    (contents_for(&source).ok()? == contents).then_some(source)
}

pub fn launch_gui() -> io::Result<()> {
    let exe = env::current_exe()?;
    if exe.parent().is_some_and(|p| p.ends_with("Contents/MacOS")) {
        return Ok(());
    }
    let contents = contents_for(&exe)?;
    let macos = contents.join("MacOS");
    let resources = contents.join("Resources");
    fs::create_dir_all(&macos)?;
    fs::create_dir_all(&resources)?;
    // Prepare complete files before replacing them, including on concurrent
    // launches. Existing processes keep their mapped executable.
    let staging = tempfile::tempdir_in(&contents)?;
    let stage = staging.path();
    fs::write(
        stage.join("Info.plist"),
        include_bytes!("../native/Info.plist"),
    )?;
    fs::write(
        stage.join("tenimon.icns"),
        include_bytes!("../assets/icons/tenimon.icns"),
    )?;
    symlink(&exe, stage.join("standalone"))?;
    let binary = stage.join("tenimon");
    if fs::hard_link(&exe, &binary).is_err() {
        fs::copy(&exe, &binary)?;
    }
    fs::rename(stage.join("Info.plist"), contents.join("Info.plist"))?;
    fs::rename(stage.join("tenimon.icns"), resources.join("tenimon.icns"))?;
    fs::rename(stage.join("standalone"), contents.join("standalone"))?;
    let gui = macos.join("tenimon");
    fs::rename(binary, &gui)?;
    drop(staging);
    Err(Command::new(gui).args(env::args_os().skip(1)).exec())
}
