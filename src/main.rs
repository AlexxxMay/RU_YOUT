//! RU_YOUT 0.1 — обход глубокой инспекции пакетов (DPI) для YouTube на macOS.
//!
//! Собралось с нуля на Rust (правило «Надёжность»: без внешних крейтов —
//! весь код приложения и его зависимости видны в репозитории). Ядро обхода —
//! движок ByeDPI (MIT, engine/byedpi), методы десинхронизации в духе zapret.

mod admin;
mod diagnostics;
mod dns_server;
mod doh;
mod engine;
mod json;
// API для второго экземпляра (macOS-ветка main); в Linux-сборке (тесты)
// используется только в тестах модуля.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod instance_lock;
// API для фронтенда macOS: в Linux-сборке (тесты/диагностика) не вызывается.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod launch_at_login;
mod netutil;
mod settings;
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod state;
mod strategies;

#[cfg(target_os = "macos")]
mod macos;

use state::VERSION;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("RU_YOUT {}", VERSION);
        return;
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "RU_YOUT {} — обход DPI для YouTube (macOS 11+)\n\n\
             Использование:\n\
             \x20 RU_YOUT                запуск приложения (macOS)\n\
             \x20 RU_YOUT --diagnose     печать отчёта диагностики в stdout\n\
             \x20 RU_YOUT --smoke-test   самопроверка интерфейса (CI)\n\
             \x20 RU_YOUT --version      версия",
            VERSION
        );
        return;
    }

    if args.iter().any(|a| a == "--diagnose") {
        let s = settings::Settings::load();
        let title = strategies::strategy(&s.strategy).title;
        println!("{}", diagnostics::run(s.proxy_port, title));
        return;
    }

    #[cfg(target_os = "macos")]
    {
        let smoke = args.iter().any(|a| a == "--smoke-test");
        // Единственный экземпляр: второй запуск будит уже открытое окно.
        let lock = match instance_lock::InstanceLock::acquire() {
            Ok(l) => l,
            Err(msg) => {
                macos::app::activate_existing();
                eprintln!("{}", msg);
                std::process::exit(0);
            }
        };
        let code = macos::app::run(smoke);
        drop(lock);
        std::process::exit(code);
    }

    #[cfg(not(target_os = "macos"))]
    {
        eprintln!(
            "RU_YOUT {}: графический интерфейс доступен только в macOS-сборке.\n\
             Доступные флаги: --diagnose, --version, --help.",
            VERSION
        );
        std::process::exit(2);
    }
}
