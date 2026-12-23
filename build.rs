use std::env;
use std::fs;
use std::path::{Path, PathBuf};

const APP_MANIFEST: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0" xmlns:asmv3="urn:schemas-microsoft-com:asm.v3">
  <assemblyIdentity version="0.3.3.0" processorArchitecture="*" name="mr-glemsi.Fluxway" type="win32"/>
  <description>Fluxway</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
  <asmv3:application>
    <asmv3:windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
    </asmv3:windowsSettings>
  </asmv3:application>
</assembly>
"#;

fn write_bgra(png_path: &str, out_dir: &Path, out_name: &str) {
    let img = image::open(png_path)
        .unwrap_or_else(|e| panic!("Failed to open {png_path}: {e}"))
        .to_rgba8();
    assert_eq!(img.dimensions(), (32, 32), "{png_path} must be 32x32");

    let mut bgra = Vec::with_capacity(32 * 32 * 4);
    for p in img.pixels() {
        bgra.push(p[2]);
        bgra.push(p[1]);
        bgra.push(p[0]);
        bgra.push(p[3]);
    }
    fs::write(out_dir.join(out_name), bgra)
        .unwrap_or_else(|e| panic!("Failed to write {out_name}: {e}"));
}

fn main() {
    slint_build::compile("ui/main.slint").expect("Slint build failed");

    for asset in [
        "assets/fluxway.ico",
        "assets/fluxway.png",
        "assets/tray_connected.png",
        "assets/tray_warning.png",
        "assets/tray_disconnected.png",
    ] {
        println!("cargo:rerun-if-changed={asset}");
    }

    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        winresource::WindowsResource::new()
            .set_icon("assets/fluxway.ico")
            .set_manifest(APP_MANIFEST)
            .compile()
            .expect("Windows icon resource failed");
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    write_bgra("assets/tray_connected.png", &out_dir, "tray_connected.bgra");
    write_bgra("assets/tray_warning.png", &out_dir, "tray_warning.bgra");
    write_bgra(
        "assets/tray_disconnected.png",
        &out_dir,
        "tray_disconnected.bgra",
    );
}
