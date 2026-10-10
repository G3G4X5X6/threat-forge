fn main() {
    let dist = std::path::Path::new("web/dist");
    if !dist.join("index.html").exists() {
        let _ = std::fs::create_dir_all(dist);
        let _ = std::fs::write(
            dist.join("index.html"),
            r#"<!doctype html><html><head><meta charset="utf-8"><title>Threat Forge</title></head><body><p>Frontend is not built. Run <code>npm install && npm run build</code> in <code>web/</code>.</p></body></html>"#,
        );
    }
    println!("cargo:rerun-if-changed=web/dist/index.html");
    println!("cargo:rerun-if-changed=migrations");
    println!("cargo:rerun-if-changed=migrations/postgres");
    println!("cargo:rerun-if-changed=rules");
    println!("cargo:rerun-if-changed=templates");
}
