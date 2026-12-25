fn main() {
    tauri_build::build();
    // Let the Windows lib test link the same manifest as the desktop binary.
    if std::env::var("TARGET").is_ok_and(|target| target.ends_with("windows-msvc")) {
        println!(
            "cargo:rustc-link-search=native={}",
            std::env::var("OUT_DIR").unwrap()
        );
    }
}
