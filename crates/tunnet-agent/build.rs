//! On Windows, copy vendored `resources/wintun/<arch>/wintun.dll` next to built binaries.

#[cfg(windows)]
mod wintun_bundle {
    include!("build/wintun_bundle.rs");
}

fn main() {
    #[cfg(windows)]
    {
        let resources = std::path::PathBuf::from(
            std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"),
        )
        .join("resources/wintun");
        wintun_bundle::bundle(&resources);
    }
}
