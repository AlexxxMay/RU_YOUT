//! Привилегированные операции: системный прокси, DNS, /etc/resolver,
//! запуск и остановка движка от root.
//!
//! Безопасность (правило «Безопасность»):
//!   * скрипт собирается только из констант и проверенных значений:
//!     порт — u16, имена сетевых служб экранируются, аргументы движка
//!     сначала разбиваются на токены (strategies::split_args), затем
//!     каждый токен экранируется отдельно — конкатенация строк пользователя
//!     в shell не происходит;
//!   * выполняется один раз через `osascript … with administrator
//!     privileges` — без сохранения пароля и без отключения Gatekeeper,
//!     SIP или других механизмов защиты macOS;
//!   * удаление файлов /etc/resolver выполняется только если в них есть
//!     наш маркер RU_YOUT-DOH — чужие файлы не трогаются;
//!   * убийство старого движка проверяет имя процесса (byedpi/ciadpi) и
//!     личность процесса через `ps` перед принудительной остановкой.

use crate::engine;
use crate::strategies;
use std::path::Path;
use std::process::Command;

pub const DOH_MARKER: &str = "RU_YOUT-DOH";

/// Домены, запросы к которым идут через локальный DoH-резолвер
/// (файлы /etc/resolver/<домен>). Именно их подменяет провайдер.
pub const DOH_DOMAINS: &[&str] = &[
    "google.com",
    "googleapis.com",
    "googlevideo.com",
    "googleusercontent.com",
    "ggpht.com",
    "gstatic.com",
    "ytimg.com",
    "youtube.com",
    "youtube-nocookie.com",
    "youtu.be",
];

/// Фазовый маркер: создаётся скриптом перед сменой DNS-серверов,
/// чтобы при сбое приложение знало, нужно ли возвращать «Empty».
pub const DNS_PHASE_FILE: &str = "/tmp/ru_yout_dns_phase";

pub const NETWORKSETUP: &str = "/usr/sbin/networksetup";
pub const OSASCRIPT: &str = "/usr/bin/osascript";

/// Список DNS-серверов по режиму. Пустой массив — не менять DNS.
pub fn dns_servers(mode: &str) -> Vec<&'static str> {
    match mode {
        "cloudflare" => vec!["1.1.1.1", "1.0.0.1"],
        "google" => vec!["8.8.8.8", "8.8.4.4"],
        "yandex" => vec!["77.88.8.8", "77.88.8.1"],
        _ => Vec::new(),
    }
}

/// HTTPS-эндпоинт DNS-over-HTTPS по режиму (None — DoH недоступен).
pub fn doh_endpoint(mode: &str) -> Option<&'static str> {
    match mode {
        "cloudflare" => Some("https://cloudflare-dns.com/dns-query"),
        "google" => Some("https://dns.google/dns-query"),
        "yandex" => Some("https://common.dot.dns.yandex.net/dns-query"),
        _ => None,
    }
}

/// Запасные DoH-эндпоинты: если провайдер блокирует выбранный DoH-сервис
/// (так делает, например, МТС), запросы уходят другим.
pub fn doh_fallbacks(mode: &str) -> Vec<&'static str> {
    ["cloudflare", "google", "yandex"]
        .iter()
        .filter(|m| **m != mode)
        .filter_map(|m| doh_endpoint(m))
        .collect()
}

/// Экранирование значения для одинарных кавычек в shell.
pub fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Ошибка привилегированной операции.
#[derive(Debug, PartialEq)]
pub enum AdminError {
    /// Пользователь отменил запрос пароля администратора.
    Cancelled,
    /// Скрипт завершился ошибкой (текст вывода osascript).
    Failed(String),
}

impl AdminError {
    pub fn message(&self) -> String {
        match self {
            AdminError::Cancelled => {
                "Запрос прав администратора отменён.".to_string()
            }
            AdminError::Failed(text) => {
                format!("Не удалось применить сетевые настройки: {}", text)
            }
        }
    }
}

/// Список сетевых служб macOS (Wi-Fi, Ethernet и т.д.).
pub fn list_network_services() -> Vec<String> {
    let output = match Command::new(NETWORKSETUP)
        .arg("-listallnetworkservices")
        .output()
    {
        Ok(o) => o,
        Err(_) => return Vec::new(),
    };
    if !output.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&output.stdout);
    text.lines()
        .skip(1) // служебная строка-заголовок
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .map(|l| l.strip_prefix('*').unwrap_or(l).to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

/// Параметры скрипта включения.
pub struct EnableOptions {
    pub port: u16,
    pub services: Vec<String>,
    pub dns: Vec<String>,
    pub doh: bool,
    /// Движок, который должен быть запущен от root этим же скриптом.
    pub root_engine: Option<PathBufArgs>,
    /// Проверять ли свободность порта перед настройкой сети.
    /// Ложное срабатывание, когда движок уже слушает порт от имени
    /// пользователя, поэтому для user-режима выключается.
    pub check_port_free: bool,
}

pub struct PathBufArgs {
    pub path: std::path::PathBuf,
    pub args: Vec<String>,
}

/// Блок остановки старого движка от root (идентичность через ps).
/// Порт передаётся:0.1.1 добавляет остановку владельца порта, когда
/// pidfile отсутствует или устарел («осиротевший» root-движок).
fn engine_kill_block(port: u16) -> String {
    format!(
        r#"keep_pid=0
if [ -f {pid} ]; then
    old_pid=$(/bin/cat {pid})
    case "$old_pid" in
        ''|*[!0-9]*|0|1) ;;
        *)
            old_command=$(/bin/ps -p "$old_pid" -o comm= 2>/dev/null | /usr/bin/sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
            case "$old_command" in
                byedpi|*/byedpi|ciadpi|*/ciadpi)
                    identity=$(/bin/ps -p "$old_pid" -o lstart= -o comm= 2>/dev/null)
                    kill "$old_pid" 2>/dev/null || true
                    attempts=0
                    while kill -0 "$old_pid" 2>/dev/null && [ "$attempts" -lt 30 ]; do
                        attempts=$((attempts + 1))
                        sleep 0.1
                    done
                    if [ -n "$identity" ] && [ "$(/bin/ps -p "$old_pid" -o lstart= -o comm= 2>/dev/null)" = "$identity" ]; then
                        kill -KILL "$old_pid" 2>/dev/null || true
                        attempts=0
                        while [ "$attempts" -lt 20 ] && [ "$(/bin/ps -p "$old_pid" -o lstart= -o comm= 2>/dev/null)" = "$identity" ]; do
                            attempts=$((attempts + 1))
                            sleep 0.1
                        done
                        if [ "$(/bin/ps -p "$old_pid" -o lstart= -o comm= 2>/dev/null)" = "$identity" ]; then
                            keep_pid=1
                        fi
                    fi
                    ;;
            esac
            ;;
    esac
    if [ "$keep_pid" -eq 0 ]; then
        rm -f {pid}
    fi
fi
# 0.1.1: pidfile потерян/устарел, но порт держит наш движок — останавливаем
# владельца порта напрямую (лечит осиротевший root-движок прошлых сеансов).
if [ "$keep_pid" -eq 0 ]; then
    holder_pid=$(/usr/sbin/lsof -nP -iTCP:{port} -sTCP:LISTEN -t 2>/dev/null | /usr/bin/head -1)
    if [ -n "$holder_pid" ]; then
        holder_cmd=$(/bin/ps -p "$holder_pid" -o comm= 2>/dev/null | /usr/bin/sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
        case "$holder_cmd" in
            byedpi|*/byedpi|ciadpi|*/ciadpi)
                identity=$(/bin/ps -p "$holder_pid" -o lstart= -o comm= 2>/dev/null)
                kill "$holder_pid" 2>/dev/null || true
                attempts=0
                while kill -0 "$holder_pid" 2>/dev/null && [ "$attempts" -lt 30 ]; do
                    attempts=$((attempts + 1))
                    sleep 0.1
                done
                if [ -n "$identity" ] && [ "$(/bin/ps -p "$holder_pid" -o lstart= -o comm= 2>/dev/null)" = "$identity" ]; then
                    kill -KILL "$holder_pid" 2>/dev/null || true
                    attempts=0
                    while [ "$attempts" -lt 20 ] && [ "$(/bin/ps -p "$holder_pid" -o lstart= -o comm= 2>/dev/null)" = "$identity" ]; do
                        attempts=$((attempts + 1))
                        sleep 0.1
                    done
                    if [ "$(/bin/ps -p "$holder_pid" -o lstart= -o comm= 2>/dev/null)" = "$identity" ]; then
                        keep_pid=1
                    fi
                fi
                ;;
        esac
    fi
fi"#,
        pid = shell_quote(engine::ROOT_PID),
        port = port,
    )
}

/// Скрипт остановки одного движка на порту (без изменения прокси/DNS):
/// используется при старте, когда порт занят нашим осиротевшим движком.
pub fn build_kill_only_script(port: u16) -> String {
    let mut script = engine_kill_block(port);
    script.push('\n');
    script.push_str("if [ \"$keep_pid\" -ne 0 ]; then echo RU_YOUT_STOP_FAILED; fi\n");
    script
}

/// Строка запуска движка от root: игнорирование HUP + pidfile.
fn engine_launch_line(path: &Path, args: &[String]) -> String {
    let mut cmd = shell_quote(&path.to_string_lossy());
    for a in args {
        cmd.push(' ');
        cmd.push_str(&shell_quote(a));
    }
    format!(
        "(trap '' HUP; exec {cmd}) </dev/null > {log} 2>&1 & engine_pid=$!; echo \"$engine_pid\" > {pid}; chmod 644 {log} {pid} || true",
        cmd = cmd,
        log = shell_quote(engine::ROOT_LOG),
        pid = shell_quote(engine::ROOT_PID),
    )
}

/// Скрипт включения: остановка старого движка, проверка порта, запуск
/// нового (опционалentно от root), настройка прокси/DNS/resolver.
pub fn build_enable_script(opts: &EnableOptions) -> String {
    let mut script = String::new();
    // Убираем возможный фазовый маркер прошлого сбоя — дальше по скрипту
    // он создаётся заново непосредственно перед сменой DNS.
    script.push_str(&format!("rm -f {}\n", shell_quote(DNS_PHASE_FILE)));
    script.push_str(&engine_kill_block(opts.port));
    script.push('\n');
    script.push_str("if [ \"$keep_pid\" -ne 0 ]; then echo RU_YOUT_STOP_FAILED; exit 0; fi\n");
    if opts.check_port_free {
        script.push_str(&format!(
            "if /usr/sbin/lsof -nP -iTCP:{port} -sTCP:LISTEN >/dev/null 2>&1; then echo RU_YOUT_PORT_BUSY; exit 0; fi\n",
            port = opts.port
        ));
    }
    if let Some(engine_launch) = &opts.root_engine {
        script.push_str(&engine_launch_line(&engine_launch.path, &engine_launch.args));
        script.push('\n');
        script.push_str(&format!(
            r#"attempts=0
while ! /usr/sbin/lsof -nP -a -p "$engine_pid" -iTCP:{port} -sTCP:LISTEN >/dev/null 2>&1; do
    if ! kill -0 "$engine_pid" 2>/dev/null || [ "$attempts" -ge 30 ]; then
        kill "$engine_pid" 2>/dev/null || true
        rm -f {pid}
        echo RU_YOUT_ENGINE_FAILED
        exit 0
    fi
    attempts=$((attempts + 1))
    sleep 0.2
done
"#,
            port = opts.port,
            pid = shell_quote(engine::ROOT_PID)
        ));
    }
    // Дальше — только успешные пути: ошибка networksetup должна быть
    // видна как сбой скрипта (osascript вернёт ненулевой код).
    script.push_str("set -e\n");
    for svc in &opts.services {
        let name = shell_quote(svc);
        script.push_str(&format!(
            "{ns} -setwebproxy {name} 127.0.0.1 {port}\n",
            ns = NETWORKSETUP,
            name = name,
            port = opts.port
        ));
        script.push_str(&format!(
            "{ns} -setsecurewebproxy {name} 127.0.0.1 {port}\n",
            ns = NETWORKSETUP,
            name = name,
            port = opts.port
        ));
        script.push_str(&format!(
            "{ns} -setsocksfirewallproxy {name} 127.0.0.1 {port}\n",
            ns = NETWORKSETUP,
            name = name,
            port = opts.port
        ));
        script.push_str(&format!(
            "{ns} -setproxybypassdomains {name} localhost 127.0.0.1 '*.local' 169.254/16 cloudflare-dns.com dns.google common.dot.dns.yandex.net\n",
            ns = NETWORKSETUP,
            name = name
        ));
        script.push_str(&format!("{ns} -setwebproxystate {name} on\n", ns = NETWORKSETUP, name = name));
        script.push_str(&format!(
            "{ns} -setsecurewebproxystate {name} on\n",
            ns = NETWORKSETUP,
            name = name
        ));
        script.push_str(&format!(
            "{ns} -setsocksfirewallproxystate {name} on\n",
            ns = NETWORKSETUP,
            name = name
        ));
    }
    // DNS-серверы — отдельной фазой после прокси: при сбое до этой точки
    // восстановление не трогает DNS пользователя (маркер фазы).
    if !opts.dns.is_empty() {
        script.push_str(&format!(
            "echo applied > {} && chmod 644 {} || true\n",
            shell_quote(DNS_PHASE_FILE),
            shell_quote(DNS_PHASE_FILE)
        ));
        for svc in &opts.services {
            let name = shell_quote(svc);
            let list: Vec<String> = opts.dns.iter().map(|d| shell_quote(d)).collect();
            script.push_str(&format!(
                "{ns} -setdnsservers {name} {list}\n",
                ns = NETWORKSETUP,
                name = name,
                list = list.join(" ")
            ));
        }
    }
    if opts.doh && !opts.dns.is_empty() {
        script.push_str("mkdir -p /etc/resolver\n");
        for d in DOH_DOMAINS {
            // Классический формат без port: запросы на 127.0.0.1:53
            // перехватывает DNS-релей движка и пересылает DoH-резолверу.
            script.push_str(&format!(
                "{{ echo '# {marker}'; echo 'nameserver 127.0.0.1'; }} > /etc/resolver/{d}\n",
                marker = DOH_MARKER,
                d = d
            ));
            script.push_str(&format!("chmod 644 /etc/resolver/{d} || true\n", d = d));
        }
        script.push_str("dscacheutil -flushcache || true\n");
        script.push_str("killall -HUP mDNSResponder || true\n");
        script.push_str("killall mDNSResponder || true\n");
    }
    script.push_str("echo RU_YOUT_READY\n");
    script
}

/// Скрипт выключения: восстановление прокси/DNS, удаление наших
/// /etc/resolver-файлов, остановка движка от root.
pub fn build_disable_script(restore_dns: bool, port: u16) -> String {
    build_disable_script_with_services(restore_dns, &list_network_services(), port)
}

/// Вариант с явным списком служб (используется в тестах и в restore_network_with).
pub fn build_disable_script_with_services(restore_dns: bool, services: &[String], port: u16) -> String {
    let mut script = String::new();
    script.push_str("set -e\n");
    for svc in services {
        let name = shell_quote(svc);
        script.push_str(&format!(
            "{ns} -setwebproxystate {name} off\n",
            ns = NETWORKSETUP,
            name = name
        ));
        script.push_str(&format!(
            "{ns} -setsecurewebproxystate {name} off\n",
            ns = NETWORKSETUP,
            name = name
        ));
        script.push_str(&format!(
            "{ns} -setsocksfirewallproxystate {name} off\n",
            ns = NETWORKSETUP,
            name = name
        ));
        if restore_dns {
            script.push_str(&format!(
                "{ns} -setdnsservers {name} Empty\n",
                ns = NETWORKSETUP,
                name = name
            ));
        }
    }
    if restore_dns {
        for d in DOH_DOMAINS {
            script.push_str(&format!(
                "if [ -f /etc/resolver/{d} ] && grep -q '{marker}' /etc/resolver/{d}; then rm -f /etc/resolver/{d}; fi\n",
                d = d,
                marker = DOH_MARKER
            ));
        }
        script.push_str("dscacheutil -flushcache || true\n");
        script.push_str("killall -HUP mDNSResponder || true\n");
        script.push_str("killall mDNSResponder || true\n");
    }
    // Останавливаем движок (в т.ч. запущенный от root); отказ остановки —
    // ненулевой код скрипта, приложение не сбрасывает флаги сеанса.
    script.push_str(&engine_kill_block(port));
    script.push('\n');
    script.push_str(&format!("rm -f {}\n", shell_quote(DNS_PHASE_FILE)));
    script.push_str("test \"$keep_pid\" -eq 0\n");
    script
}

/// Создавался ли фазовый маркер DNS в этом сеансе (для отката после сбоя).
pub fn dns_phase_applied() -> bool {
    std::path::Path::new(DNS_PHASE_FILE).exists()
}

/// Выполняет скрипт от имени администратора (один системный запрос пароля).
pub fn run_admin(script: &str) -> Result<String, AdminError> {
    // Порядок экранирования как в проверенной реализации 0.0.x:
    // сначала обратные слэши, затем кавычки. Переносы строк остаются
    // внутри строки AppleScript (допустимы в литералах).
    let escaped = script.replace('\\', "\\\\").replace('"', "\\\"");
    let osa = format!(
        "do shell script \"{}\" with administrator privileges",
        escaped
    );
    let output = match Command::new(OSASCRIPT).arg("-e").arg(&osa).output() {
        Ok(o) => o,
        Err(e) => return Err(AdminError::Failed(format!("osascript: {}", e))),
    };
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let err_text = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if output.status.success() {
        return Ok(text);
    }
    let combined = format!("{} {}", text, err_text);
    if combined.contains("User canceled")
        || combined.contains("user canceled")
        || combined.contains("(-128)")
    {
        return Err(AdminError::Cancelled);
    }
    Err(AdminError::Failed(if combined.trim().is_empty() {
        format!("код {}", output.status)
    } else {
        combined.trim().to_string()
    }))
}

/// Разбирает вывод успешного скрипта включения по маркерам.
/// Маркер сбоя скрипта включения. Тип нужен, чтобы0.1.1 различал:
/// «наш движок пережил остановку» (флаги сеанса НЕ сбрасываем — иначе
/// следующее включение не запустит восстановление и порт будет занят
/// вечно) и «порт занят чужим процессом» (флаги сбрасываем).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnableFailure {
    StopFailed,
    PortBusy,
    EngineFailed,
    NoReady,
}

impl EnableFailure {
    pub fn message(&self, port: u16) -> String {
        match self {
            EnableFailure::StopFailed => format!(
                "Прежний движок RU_YOUT на порту {} не завершился. Повторите включение — приложение попытается остановить его снова.",
                port
            ),
            EnableFailure::PortBusy => format!(
                "Порт {} уже занят. Закройте другой экземпляр RU_YOUT или укажите свободный порт в настройках.",
                port
            ),
            EnableFailure::EngineFailed => format!(
                "Новый движок не открыл порт прокси {}. Проверьте хвост лога в диагностике.",
                port
            ),
            EnableFailure::NoReady => "Запуск прокси не подтверждён.".to_string(),
        }
    }
}

pub fn parse_enable_output(output: &str) -> Result<(), EnableFailure> {
    if output.contains("RU_YOUT_STOP_FAILED") {
        return Err(EnableFailure::StopFailed);
    }
    if output.contains("RU_YOUT_PORT_BUSY") {
        return Err(EnableFailure::PortBusy);
    }
    if output.contains("RU_YOUT_ENGINE_FAILED") {
        return Err(EnableFailure::EngineFailed);
    }
    if output.contains("RU_YOUT_READY") {
        return Ok(());
    }
    Err(EnableFailure::NoReady)
}

/// Готовит аргументы root-запуска: приёмники, порт, IPv4 и стратегия.
pub fn root_engine_launch(settings: &crate::settings::Settings) -> PathBufArgs {
    let engine_path = engine::locate_engine().unwrap_or_default();
    let args = strategies::engine_args(
        settings.proxy_port,
        settings.ipv4_only,
        &settings.strategy,
        &settings.custom_args,
    );
    PathBufArgs {
        path: engine_path,
        args,
    }
}

/// Нужны ли права root: fake-пакеты (raw-сокет) или DNS-релей на порту 53
/// при включённом DoH и настроенном системном прокси.
pub fn needs_root(settings: &crate::settings::Settings, engine_args: &[String]) -> bool {
    if strategies::uses_fake(engine_args) {
        return true;
    }
    settings.configure_system_proxy
        && settings.dns_over_https
        && !dns_servers(&settings.dns_mode).is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::Settings;

    #[test]
    fn shell_quote_escapes_single_quotes() {
        assert_eq!(shell_quote("abc"), "'abc'");
        assert_eq!(shell_quote("a'b"), "'a'\\''b'");
        assert_eq!(shell_quote(""), "''");
        assert_eq!(shell_quote("a b; rm -rf /"), "'a b; rm -rf /'");
    }

    #[test]
    fn enable_script_contains_markers_and_checks() {
        let opts = EnableOptions {
            port: 2080,
            services: vec!["Wi-Fi".into(), "USB 10/100 LAN".into()],
            dns: vec!["1.1.1.1".into(), "1.0.0.1".into()],
            doh: true,
            root_engine: Some(PathBufArgs {
                path: Path::new("/Applications/RU_YOUT.app/Contents/Resources/bin/byedpi").into(),
                args: vec!["-p".into(), "2080".into(), "--split".into(), "1+s".into()],
            }),
            check_port_free: true,
        };
        let script = build_enable_script(&opts);
        assert!(script.contains("RU_YOUT_READY"));
        assert!(script.contains("RU_YOUT_PORT_BUSY"));
        assert!(script.contains("RU_YOUT_STOP_FAILED"));
        assert!(script.contains("RU_YOUT_ENGINE_FAILED"));
        assert!(script.contains("-setwebproxy 'Wi-Fi' 127.0.0.1 2080"));
        assert!(script.contains("-setdnsservers 'USB 10/100 LAN' '1.1.1.1' '1.0.0.1'"));
        assert!(script.contains("# RU_YOUT-DOH"));
        assert!(script.contains("nameserver 127.0.0.1"));
        assert!(script.contains("set -e"));
        // аргументы движка экранированы по одному
        assert!(script.contains("'--split' '1+s'"));
        // порядок: kill → port → launch → wait → networksetup
        let kill_pos = script.find("keep_pid=0").unwrap();
        let port_pos = script.find("RU_YOUT_PORT_BUSY").unwrap();
        let launch_pos = script.find("trap '' HUP").unwrap();
        let net_pos = script.find("-setwebproxy").unwrap();
        assert!(kill_pos < port_pos && port_pos < launch_pos && launch_pos < net_pos);
    }

    #[test]
    fn enable_script_without_engine_skips_launch() {
        let opts = EnableOptions {
            port: 1080,
            services: vec!["Wi-Fi".into()],
            dns: vec![],
            doh: false,
            root_engine: None,
            check_port_free: false,
        };
        let script = build_enable_script(&opts);
        assert!(!script.contains("trap '' HUP"));
        assert!(!script.contains("RU_YOUT_PORT_BUSY"));
        assert!(!script.contains("/etc/resolver"));
        assert!(script.contains("RU_YOUT_READY"));
    }

    #[test]
    fn disable_script_restores_and_checks_engine() {
        // Список служб передаём явно: на Linux networksetup отсутствует.
        let services = vec!["Wi-Fi".to_string(), "USB 10/100/1000 LAN".to_string()];
        let script = build_disable_script_with_services(true, &services, 2080);
        assert!(script.starts_with("set -e"));
        assert!(script.contains("-setwebproxystate"));
        assert!(script.contains("-setdnsservers") && script.contains("Empty"));
        assert!(script.contains("grep -q 'RU_YOUT-DOH'"));
        assert!(script.contains("test \"$keep_pid\" -eq 0"));

        let no_dns = build_disable_script_with_services(false, &services, 2080);
        assert!(!no_dns.contains("-setdnsservers"));
        assert!(!no_dns.contains("/etc/resolver"));

        // Без служб скрипт восстановления не имеет смысла (см. restore_network_with).
        let empty = build_disable_script_with_services(true, &[], 2080);
        assert!(!empty.contains("networksetup"));
    }

    #[test]
    fn enable_output_parsing() {
        assert!(parse_enable_output("что-то\nRU_YOUT_READY\n").is_ok());
        assert_eq!(
            parse_enable_output("RU_YOUT_PORT_BUSY"),
            Err(EnableFailure::PortBusy)
        );
        assert_eq!(
            parse_enable_output("RU_YOUT_STOP_FAILED"),
            Err(EnableFailure::StopFailed)
        );
        assert_eq!(
            parse_enable_output("RU_YOUT_ENGINE_FAILED"),
            Err(EnableFailure::EngineFailed)
        );
        assert_eq!(parse_enable_output(""), Err(EnableFailure::NoReady));
        assert!(EnableFailure::StopFailed.message(2080).contains("2080"));
        assert!(EnableFailure::PortBusy.message(2083).contains("2083"));
    }

    #[test]
    fn kill_block_handles_lost_pidfile_and_owner_port() {
        let block = engine_kill_block(2083);
        // comm сравнивается без ведущих/хвостовых пробелов (macOS ps).
        assert!(block.contains("/usr/bin/sed 's/^[[:space:]]*//;s/[[:space:]]*$//'"));
        // Стадия остановки владельца порта, когда pidfile потерян (0.1.1).
        assert!(block.contains("lsof -nP -iTCP:2083 -sTCP:LISTEN -t"));
        assert!(block.contains("holder_pid"));
        assert!(block.contains("byedpi|*/byedpi|ciadpi|*/ciadpi"));
        // Идентичность перед повторной остановкой сохраняется.
        assert!(block.contains("lstart="));
        // Скрипт остановки одного движка — маркер для приложения.
        let kill_only = build_kill_only_script(2083);
        assert!(kill_only.contains("RU_YOUT_STOP_FAILED"));
        assert!(kill_only.contains("lsof -nP -iTCP:2083"));
        // В выключении скрипт по-прежнему завершается проверкой keep_pid.
        let disable = build_disable_script_with_services(true, &["Wi-Fi".into()], 2080);
        assert!(disable.contains("test \"$keep_pid\" -eq 0"));
        assert!(disable.contains("lsof -nP -iTCP:2080"));
    }

    #[test]
    fn root_requirements() {
        let mut s = Settings::default();
        // По умолчанию DoH+прокси включены — для «plain» выключаем их.
        s.dns_over_https = false;
        s.dns_mode = "off".into();
        s.configure_system_proxy = false;
        let plain = strategies::engine_args(2080, true, "auto", "");
        assert!(!needs_root(&s, &plain), "auto без DoH не требует root");

        s.dns_mode = "cloudflare".into();
        s.dns_over_https = true;
        s.configure_system_proxy = true;
        assert!(needs_root(&s, &plain), "DoH + системный прокси → релей на 53");

        s.configure_system_proxy = false;
        assert!(!needs_root(&s, &plain), "без системного прокси релей не нужен");

        s.configure_system_proxy = true;
        s.dns_over_https = false;
        assert!(!needs_root(&s, &plain));

        let fake = strategies::engine_args(2080, true, "custom", "--fake 1+s --ttl 8");
        assert!(needs_root(&s, &fake), "fake требует raw-сокет → root");
    }

    #[test]
    fn doh_endpoints_chain() {
        assert_eq!(
            doh_endpoint("cloudflare"),
            Some("https://cloudflare-dns.com/dns-query")
        );
        assert!(doh_endpoint("off").is_none());
        let fb = doh_fallbacks("cloudflare");
        assert_eq!(fb.len(), 2);
        assert!(fb.contains(&"https://dns.google/dns-query"));
        assert!(!fb.contains(&"https://cloudflare-dns.com/dns-query"));
    }

    #[test]
    fn injection_attempt_stays_quoted() {
        // Строка вида имени службы с кавычками и $() не должна вырваться.
        let evil = "Wi-Fi'; rm -rf / #";
        assert_eq!(shell_quote(evil), "'Wi-Fi'\\''; rm -rf / #'");
        let opts = EnableOptions {
            port: 1,
            services: vec![evil.into()],
            dns: vec![],
            doh: false,
            root_engine: None,
            check_port_free: true,
        };
        let script = build_enable_script(&opts);
        assert!(script.contains(&shell_quote(evil)));
        assert!(!script.contains("rm -rf / # 127.0.0.1"));
    }
}
