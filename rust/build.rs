//! Embed Windows PE version resources and the application icon (Windows targets only).
fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    println!("cargo:rerun-if-changed=build.rs");
    #[cfg(target_os = "windows")]
    {
        let mut res = winresource::WindowsResource::new();
        let icon = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("assets").join("icon.ico");
        res.set_icon(&icon.to_string_lossy());
        res.set("FileDescription", "re-log-triage - offline REFramework log triage");
        res.set("ProductName", "re-log-triage");
        res.set("FileVersion", env!("CARGO_PKG_VERSION"));
        res.set("ProductVersion", env!("CARGO_PKG_VERSION"));
        res.set("OriginalFilename", "re-log-triage.exe");
        res.set("InternalName", "re-log-triage");
        res.set("LegalCopyright", "MIT License");
        res.compile().expect("compile Windows resources");
    }
}
