//! Stages the platform-appropriate pinentry binary into
//! `target/{debug,release}/` so that `pinentry::pinentry_path()`
//! resolves it at runtime via `current_exe().parent()`.
//!
//! Source: `vendor/pinentry-build/{OS}-{ARCH}/` produced by
//! `vendor/build-pinentry.sh`. If missing, emits a build warning —
//! the GUI compiles but the password flow will error at runtime.

#[cfg(target_os = "macos")]
use std::path::Path;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    #[cfg(target_os = "macos")]
    stage_pinentry_macos();

    #[cfg(target_os = "linux")]
    stage_pinentry_linux();

    #[cfg(target_os = "windows")]
    {
        stage_pinentry_windows();

        // Embed the app icon into the .exe (Explorer file icon + the
        // default taskbar icon). Path is relative to this crate's root.
        println!("cargo:rerun-if-changed=../../assets/icon/icon.ico");
        winresource::WindowsResource::new()
            .set_icon("../../assets/icon/icon.ico")
            .compile()
            .expect("embed Windows app icon");
    }

    set_windows_main_stack();
}

/// Main-thread stack reserve on Windows, matching the 8 MiB Linux and macOS
/// give it.
///
/// Windows' default is 1 MiB, which the egui update loop outgrows in debug
/// builds: unoptimized frames are large (`KeyVault::ckb_sign` alone reserves
/// ~1.5 MiB), so the main thread overflows mid-frame. Inside winit's window
/// procedure that surfaces as `0xc000041d` (fatal user-callback exception)
/// rather than a plain stack overflow.
fn set_windows_main_stack() {
    const MAIN_STACK_BYTES: u32 = 8 * 1024 * 1024;

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bins=/STACK:{MAIN_STACK_BYTES}");
    } else {
        println!("cargo:rustc-link-arg-bins=-Wl,--stack,{MAIN_STACK_BYTES}");
    }
}

/// `target/{debug,release}`: where the binaries go, and so where the staged
/// pinentry has to be.
///
/// Cargo tells a build script only `OUT_DIR`, which sits under that folder's
/// `build` folder at a depth cargo has changed between versions:
/// `build/<pkg>-<hash>/out` up to 1.97, `build/<pkg>/<hash>/out` by 1.100. So
/// the `build` folder is found by name, not by counting levels up, which
/// staged pinentry one folder too deep after the change.
fn profile_dir() -> Option<PathBuf> {
    let out = PathBuf::from(std::env::var_os("OUT_DIR")?);
    let profile = out
        .ancestors()
        .find(|dir| dir.file_name().is_some_and(|name| name == "build"))
        .and_then(|build| build.parent())
        .map(|dir| dir.to_path_buf());
    if profile.is_none() {
        println!(
            "cargo:warning=No `build` folder above OUT_DIR ({}), so the target \
			 folder is unknown and pinentry is not staged.",
            out.display()
        );
    }
    profile
}

fn workspace_root() -> Option<PathBuf> {
    let manifest = std::env::var_os("CARGO_MANIFEST_DIR")?;
    let manifest_path = PathBuf::from(manifest);
    manifest_path.parent()?.parent().map(|p| p.to_path_buf())
}

/// Maps Rust's `std::env::consts::ARCH` to `uname -m` output
/// used by `vendor/build-pinentry.sh` for the build directory name.
#[cfg(not(target_os = "windows"))]
fn uname_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "x86_64",
        other => other,
    }
}
/// macos .app is a directory, not a single binary like in case of linux and windows.
#[cfg(target_os = "macos")]
fn copy_dir_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&from, &to)?;
        } else if ty.is_symlink() {
            let target = std::fs::read_link(&from)?;
            #[cfg(unix)]
            std::os::unix::fs::symlink(target, &to)?;
            #[cfg(not(unix))]
            {
                let _ = target;
            }
        } else {
            std::fs::copy(&from, &to)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut perm = std::fs::metadata(&to)?.permissions();
                perm.set_mode(perm.mode() | 0o200);
                std::fs::set_permissions(&to, perm)?;
            }
        }
    }
    Ok(())
}

// ─── macOS ────────────────────────────────────────────────────────

#[cfg(target_os = "macos")]
fn stage_pinentry_macos() {
    let profile = match profile_dir() {
        Some(d) => d,
        None => return,
    };
    let root = match workspace_root() {
        Some(r) => r,
        None => return,
    };

    let vendor_app = root
        .join("vendor")
        .join("pinentry-build")
        .join(format!("Darwin-{}", uname_arch()))
        .join("pinentry-mac.app");

    if !vendor_app.exists() {
        println!(
            "cargo:warning=pinentry-mac.app not found at {}. \
			 Run `vendor/build-pinentry.sh` first.",
            vendor_app.display()
        );
        return;
    }

    let dst = profile.join("pinentry-mac.app");
    let _ = std::fs::remove_dir_all(&dst);
    if let Err(e) = copy_dir_recursive(&vendor_app, &dst) {
        println!(
            "cargo:warning=Failed to copy vendor pinentry-mac.app: {}",
            e
        );
    }
}

// ─── Linux ────────────────────────────────────────────────────────

#[cfg(target_os = "linux")]
fn stage_pinentry_linux() {
    let profile = match profile_dir() {
        Some(d) => d,
        None => return,
    };
    let root = match workspace_root() {
        Some(r) => r,
        None => return,
    };

    let vendor_bin = root
        .join("vendor")
        .join("pinentry-build")
        .join(format!("Linux-{}", uname_arch()))
        .join("pinentry-gtk-2");

    if !vendor_bin.exists() {
        println!(
            "cargo:warning=pinentry-gtk-2 not found at {}. \
			 Run `vendor/build-pinentry.sh` first.",
            vendor_bin.display()
        );
        return;
    }

    let dst = profile.join("pinentry-gtk-2");
    let _ = std::fs::remove_file(&dst);
    if let Err(e) = std::fs::copy(&vendor_bin, &dst) {
        println!("cargo:warning=Failed to copy vendor pinentry-gtk-2: {}", e);
    }
}

// ─── Windows ──────────────────────────────────────────────────────

#[cfg(target_os = "windows")]
fn stage_pinentry_windows() {
    let profile = match profile_dir() {
        Some(d) => d,
        None => return,
    };
    let root = match workspace_root() {
        Some(r) => r,
        None => return,
    };

    let pinentry_dir = root.join("vendor").join("pinentry-build");
    let vendor_bin = std::fs::read_dir(&pinentry_dir)
        .ok()
        .and_then(|entries| {
            entries
                .filter_map(|e| e.ok())
                .find(|e| {
                    e.file_name()
                        .to_str()
                        .is_some_and(|n| n.starts_with("MINGW64_NT"))
                })
                .map(|e| e.path().join("pinentry-w32.exe"))
        })
        .filter(|p| p.exists());

    let vendor_bin = match vendor_bin {
        Some(p) => p,
        None => {
            println!(
                "cargo:warning=pinentry-w32.exe not found under {}. \
				 Run `vendor/build-pinentry.sh` first.",
                pinentry_dir.display()
            );
            return;
        }
    };

    let dst = profile.join("pinentry-w32.exe");
    let _ = std::fs::remove_file(&dst);
    if let Err(e) = std::fs::copy(&vendor_bin, &dst) {
        println!(
            "cargo:warning=Failed to copy vendor pinentry-w32.exe: {}",
            e
        );
    }
}
