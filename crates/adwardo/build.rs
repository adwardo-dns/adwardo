use flate2::{Compression, write::GzEncoder};
use std::env;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::Command;

fn main() {
    for input in [
        "index.html",
        "ui.css",
        "src",
        "vite.config.ts",
        "tsconfig.json",
        "package.json",
        "pnpm-lock.yaml",
    ] {
        println!("cargo::rerun-if-changed=ui/{input}");
    }
    // Cargo targets can build concurrently. Keep Vite output private to each one.
    let out = env::var_os("OUT_DIR").unwrap();
    let dir = Path::new(&out).join("ui");
    let status = Command::new("pnpm")
        .current_dir("ui")
        .args(["run", "build", "--outDir"])
        .arg(&dir)
        .arg("--emptyOutDir")
        .status()
        .expect("install Node.js and pnpm to build the Adwardo dashboard");
    assert!(
        status.success(),
        "dashboard build failed. Run pnpm --dir crates/adwardo/ui install --frozen-lockfile from the repository root"
    );
    // Keep asset URLs relative when the router proxies the page under a prefix.
    let index = fs::read_to_string(dir.join("index.html")).unwrap();
    assert!(index.contains(r#"id="root""#));
    let panel = index
        .replace(r#"id="root""#, r#"id="root" data-glinet"#)
        .replace("Adwardo · Sign in", "Adwardo · Router settings")
        .replace(r#""/ui."#, r#""./ui."#);
    fs::write(dir.join("panel.html"), panel).unwrap();
    for name in ["index.html", "panel.html", "ui.js", "ui.css"] {
        let data = fs::read(dir.join(name)).unwrap();
        let mut gzip = GzEncoder::new(Vec::new(), Compression::best());
        gzip.write_all(&data).unwrap();
        fs::write(dir.join(format!("{name}.gz")), gzip.finish().unwrap()).unwrap();
    }
}
