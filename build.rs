//! Линковка системных фреймворков macOS: приложение использует классы
//! Foundation/AppKit/WebKit через динамический рантайм (objc_getClass), и
//! фреймворки должны быть подключены к бинарнику, иначе классы не
//! зарегистрированы и все вызовы на nil молча возвращают nil.

fn main() {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "macos" {
        println!("cargo:rustc-link-lib=framework=Foundation");
        println!("cargo:rustc-link-lib=framework=AppKit");
        println!("cargo:rustc-link-lib=framework=WebKit");
    }
    // Пересборка при изменении HTML-интерфейса.
    println!("cargo:rerun-if-changed=assets/app.html");
}
