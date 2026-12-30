//! Диагностика соединения: помогает понять, что именно блокирует
//! провайдер — подмену DNS, обрыв TLS по SNI, блокировку по IP или
//! проблему в браузере. Повторяет проверки RU_YOUT 0.0.16:
//! лог движка, /etc/resolver, прокси-порт, локальный DoH-резолвер,
//! релей на порту 53, прямое TCP, YouTube через прокси и напрямую,
//! контрольный сайт напрямую и через прокси, хвост лога и вердикт.

use crate::dns_server;
use crate::engine;
use crate::netutil;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

/// Запускает проверки и возвращает готовый текст отчёта.
pub fn run(proxy_port: u16, strategy_title: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    lines.push("== Диагностика RU_YOUT ==".to_string());
    lines.push(format!("Стратегия: {}", strategy_title));

    // 1. Лог движка: версия движка и fake-пакеты
    lines.push(format!("1. Движок обхода (лог): {}", engine_log_summary()));

    // 2. Файлы /etc/resolver
    let resolver = resolver_file_check();
    lines.push(format!("2. Файл /etc/resolver/youtube.com: {}", resolver.1));

    // 3. Прокси-порт слушает?
    let proxy = port_listening(proxy_port);
    let owner = if proxy.0 {
        netutil::port_owner(proxy_port)
    } else {
        None
    };
    lines.push(format!(
        "3. Прокси RU_YOUT (127.0.0.1:{}): {}",
        proxy_port,
        if proxy.0 {
            match owner {
                Some(o) => format!("OK — порт принимает соединения (владелец: {})", o),
                None => "OK — порт принимает соединения \
                    (владелец не виден из пользовательского контекста — \
                    вероятно, это root-движок: выключите и включите снова)".to_string(),
            }
        } else {
            "ОШИБКА — не слушает".to_string()
        }
    ));

    // 4. DNS через локальный DoH-резолвер
    let dns = query_local_dns_check("www.youtube.com", dns_server::LISTEN_PORT);
    lines.push(format!(
        "4. DNS через DoH-резолвер (127.0.0.1:{}): {}",
        dns_server::LISTEN_PORT,
        format_check(&dns)
    ));

    if resolver.0 {
        let relay = query_local_dns_check("www.youtube.com", 53);
        lines.push(format!("4a. DNS через релей (127.0.0.1:53): {}", format_check(&relay)));
    }

    // 5. TCP к youtube напрямую (без прокси)
    let tcp = tcp_check("www.youtube.com", 443, Duration::from_secs(6));
    lines.push(format!(
        "5. TCP к www.youtube.com:443 напрямую: {}",
        if tcp.0 {
            "OK".to_string()
        } else {
            format!("ОШИБКА — {}", tcp.1)
        }
    ));

    // 6. HTTPS через прокси обхода
    let via_proxy = youtube_proxy_check(proxy_port);
    lines.push(format!(
        "6. YouTube через прокси RU_YOUT: {}",
        format_check(&via_proxy)
    ));
    let video_via_proxy = if proxy.0 {
        googlevideo_proxy_check(proxy_port)
    } else {
        (false, "порт не слушает".to_string())
    };
    lines.push(format!(
        "6a. YouTube видеохост googlevideo.com через прокси: {}",
        format_check(&video_via_proxy)
    ));

    // 7. HTTPS к youtube напрямую
    let direct = http_check("https://www.youtube.com/generate_204", None, 8, Some(204));
    lines.push(format!(
        "7. YouTube напрямую (без прокси): {}",
        format_check(&direct)
    ));

    // 8. Контрольный зарубежный хост напрямую
    let control = http_check("https://example.com/", None, 8, None);
    lines.push(format!(
        "8. Контрольный сайт example.com напрямую: {}",
        format_check(&control)
    ));

    let control_via_proxy = if proxy.0 {
        http_check("https://example.com/", Some(proxy_port), 8, None)
    } else {
        (false, "порт не слушает".to_string())
    };
    lines.push(format!(
        "9. Контрольный сайт example.com через прокси: {}",
        format_check(&control_via_proxy)
    ));

    // Хвост лога читается ПОСЛЕ всех запросов (0.0.16).
    let log_tail = engine_log_tail(12);
    lines.push(String::new());
    lines.push("-- Хвост лога движка --".to_string());
    lines.push(log_tail.clone());
    lines.push(String::new());
    lines.push("-- Вывод --".to_string());
    lines.push(verdict(
        proxy,
        dns,
        log_tail,
        tcp,
        via_proxy,
        video_via_proxy,
        direct,
        control,
        control_via_proxy,
    ));
    lines.join("\n")
}

fn format_check(check: &(bool, String)) -> String {
    if check.0 {
        format!("OK — {}", check.1)
    } else {
        format!("ОШИБКА — {}", check.1)
    }
}

/// Проверка файла /etc/resolver/youtube.com.
fn resolver_file_check() -> (bool, String) {
    let path = "/etc/resolver/youtube.com";
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(_) => {
            return (
                false,
                "файл отсутствует — системный DNS идёт провайдеру".to_string(),
            )
        }
    };
    let lines: Vec<&str> = text
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    (true, format!("есть, строки: {}", lines.join(" | ")))
}

fn port_listening(port: u16) -> (bool, String) {
    (netutil::port_listening(port), String::new())
}

/// Сводка по событиям DNS-релея и движка.
fn engine_log_summary() -> String {
    let path = match engine::newest_log_path() {
        Some(p) => p,
        None => return "лог запуска системного движка недоступен".to_string(),
    };
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(_) => return "лог запуска системного движка недоступен".to_string(),
    };
    let relay_ok = text.contains("dns-relay: UDP");
    let relay_fail = text.contains("dns-relay: bind");
    let fake_sent = text
        .lines()
        .filter(|l| l.contains("fake:") && l.contains("отправлен"))
        .count();
    let no_seq = text.contains("нет seq/ack");
    let raw_fail = text.contains("raw-сегмент не отправлен");
    let sniffer = text
        .lines()
        .find(|l| l.contains("sniffer:"))
        .map(|l| l.trim().to_string());
    let not_resolved = text.lines().filter(|l| l.contains("not resolved")).count();

    let mut parts: Vec<String> = Vec::new();
    parts.push(if relay_ok {
        "DNS-релей активен (root)".to_string()
    } else if relay_fail {
        "релей :53 не смог занять порт — вероятно, остался старый движок".to_string()
    } else {
        "в логе нет подтверждения запуска DNS-релея".to_string()
    });
    if let Some(s) = sniffer {
        parts.push(s);
    }
    if fake_sent > 0 {
        parts.push(format!("fake-сегменты отправляются ({})", fake_sent));
    } else if no_seq {
        parts.push("нет seq/ack — fake пропущен (см. строку sniffer)".to_string());
    } else if raw_fail {
        parts.push("raw-отправка не удалась (нужен root)".to_string());
    } else {
        parts.push(
            "fake-сегментов в логе нет (соединений с TLS не было или стратегия без fake)"
                .to_string(),
        );
    }
    if not_resolved > 0 {
        parts.push(format!("ошибок резолвинга: {}", not_resolved));
    }
    parts.join("; ")
}

fn engine_log_tail(max_lines: usize) -> String {
    let text = engine::read_engine_log_tail(64 * 1024);
    if text.trim().is_empty() {
        return "(лог пуст)".to_string();
    }
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join("\n")
}

/// Проверка локального резолвера UDP-запросом.
fn query_local_dns_check(name: &str, port: u16) -> (bool, String) {
    match netutil::query_local_dns(name, port) {
        Ok(ips) => (true, format!("{} → {}", name, ips.join(", "))),
        Err(detail) => (false, detail),
    }
}

fn tcp_check(host: &str, port: u16, timeout: Duration) -> (bool, String, bool) {
    netutil::tcp_check(host, port, timeout)
}

// ---------------------------------------------------------------------------
// HTTPS-проверки через curl
// ---------------------------------------------------------------------------

fn curl_binary() -> &'static str {
    if Path::new("/usr/bin/curl").exists() {
        "/usr/bin/curl"
    } else {
        "curl"
    }
}

/// HTTPS-запрос: `proxy = None` — напрямую (мимо системного прокси),
/// `Some(port)` — через локальный прокси обхода (CONNECT).
fn http_check(url: &str, proxy: Option<u16>, timeout: u32, expected: Option<u16>) -> (bool, String) {
    http_check_inner(url, proxy, timeout, expected, false)
}

/// Проверяет именно доступность TLS/HTTP хоста. Любой HTTP-ответ (в т.ч.
/// 404 от корня googlevideo.com) доказывает, что соединение прошло; статус
/// контента при этом не оценивается.
fn http_reachability_check(url: &str, proxy: Option<u16>, timeout: u32) -> (bool, String) {
    http_check_inner(url, proxy, timeout, None, true)
}

fn http_check_inner(
    url: &str,
    proxy: Option<u16>,
    timeout: u32,
    expected: Option<u16>,
    allow_any_http: bool,
) -> (bool, String) {
    let mut cmd = Command::new(curl_binary());
    cmd.arg("-sS")
        .arg("--max-time")
        .arg(timeout.to_string())
        .arg("-o")
        .arg("/dev/null")
        .arg("-w")
        .arg("%{http_code}");
    match proxy {
        Some(port) => {
            cmd.arg("--proxy").arg(format!("http://127.0.0.1:{}", port));
            // Не отключать прокси из переменных окружения.
            cmd.arg("--noproxy").arg("");
        }
        None => {
            cmd.arg("--noproxy").arg("*");
        }
    }
    cmd.arg(url);
    cmd.stdin(Stdio::null()).stderr(Stdio::null());
    let output = match cmd.output() {
        Ok(o) => o,
        Err(e) => return (false, format!("curl: {}", e)),
    };
    let code_text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let http_code: u16 = code_text.parse().unwrap_or(0);
    if output.status.success() && http_code != 0 {
        let ok = if allow_any_http {
            true
        } else {
            match expected {
                Some(want) => http_code == want,
                None => (200..400).contains(&http_code),
            }
        };
        return (ok, format!("HTTP {}", http_code));
    }
    let curl_code = output.status.code().unwrap_or(-1);
    (false, curl_error(curl_code))
}

fn curl_error(code: i32) -> String {
    match code {
        6 => "DNS не нашёл хост".to_string(),
        7 | 56 => "соединение сброшено".to_string(),
        28 => "таймаут".to_string(),
        35 | 51 | 60 | 77 | 82 | 91 => {
            "TLS-ошибка (фильтр сбрасывает шифрование?)".to_string()
        }
        52 => "пустой ответ сервера".to_string(),
        5 => "прокси недоступен".to_string(),
        other => format!("curl error {}", other),
    }
}

/// Проверка YouTube через прокси обхода (HTTP 204 — как в 0.0.x).
pub fn youtube_proxy_check(port: u16) -> (bool, String) {
    http_check(
        "https://www.youtube.com/generate_204",
        Some(port),
        8,
        Some(204),
    )
}

/// Отдельная проверка видеохоста: сайт YouTube может отвечать, пока
/// googlevideo.com уже обрывается или не проходит через обход.
pub fn googlevideo_proxy_check(port: u16) -> (bool, String) {
    http_reachability_check("https://googlevideo.com/", Some(port), 8)
}

// ---------------------------------------------------------------------------
// Вердикт
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn verdict(
    proxy: (bool, String),
    dns: (bool, String),
    log_tail: String,
    tcp: (bool, String, bool),
    via_proxy: (bool, String),
    video_via_proxy: (bool, String),
    direct: (bool, String),
    control: (bool, String),
    control_via_proxy: (bool, String),
) -> String {
    if via_proxy.0 && !video_via_proxy.0 {
        return format!(
            "Сайт YouTube через прокси доступен, но видеохост googlevideo.com не прошёл проверку: {}. \
Это отделяет проблему видео от загрузки сайта/thumbnails. Проверьте fragmented ClientHello, \
IPv4-only и QUIC; отправьте пункт 6a и хвост лога.",
            video_via_proxy.1
        );
    }
    if via_proxy.0 {
        return "Проверочный запрос YouTube через прокси RU_YOUT вернул HTTP 204, а видеохост \
googlevideo.com также ответил. Если видео всё равно не грузятся, проверьте QUIC и range-запросы \
в браузере."
            .to_string();
    }
    if log_tail.contains("proxy: bind TCP listener: Address already in use") {
        return "Движок не смог занять TCP-порт прокси. Открытый порт не подтверждает, \
что отвечает RU_YOUT. Закройте другой экземпляр приложения или выберите свободный порт \
в настройках."
            .to_string();
    }
    if direct.0 {
        return "Проверочный запрос YouTube доступен напрямую, но не через прокси RU_YOUT."
            .to_string();
    }
    if tcp.2 && dns.0 && proxy.0 {
        return "Локальный DoH возвращает адреса, но системный DNS macOS не разрешает имя \
YouTube. Проверьте настройки /etc/resolver и запуск DNS-релея на порту 53 (пункты 1–2). \
Версию движка по этому отчёту определить нельзя."
            .to_string();
    }
    if !proxy.0 {
        return "Движок не слушает прокси-порт — Safari именно поэтому показывает \
«Не может подключиться к прокси-серверу (ошибка 310)». Переподключитесь (Выкл → Вкл). \
Если не помогло — пришлите этот отчёт."
            .to_string();
    }
    if !dns.0 {
        return "Проверка локального DoH-резолвера не прошла (пункт 4). Переподключитесь; \
если не поможет — DNS-серверы → «Яндекс», DoH включён, и напишите нам этот отчёт."
            .to_string();
    }
    if !control.0 {
        return "Даже контрольный сайт недоступен напрямую — проверьте интернет-соединение \
или отключите VPN/антивирус с фильтрацией трафика."
            .to_string();
    }
    if tcp.2 {
        return "Системный DNS macOS не разрешает имя YouTube. Прямое TCP-соединение не \
проверено."
            .to_string();
    }
    if control.0 && !control_via_proxy.0 {
        return "Контрольный сайт доступен напрямую, но не через прокси (пункты 8–9). \
По этой проверке нельзя считать сбой специфичным для YouTube."
            .to_string();
    }
    if !tcp.0 {
        return "Прямое TCP-соединение с проверенным адресом YouTube не установлено. \
По одной попытке нельзя определить причину сбоя."
            .to_string();
    }
    "Прямое TCP-соединение установлено, но HTTPS-проверки YouTube не прошли. \
Причину сбоя уточняют результаты в пунктах 6–7 и хвост лога."
        .to_string()
}

/// Нормализует отчёт для буфера обмена: чистим управляющие символы,
/// схлопываем пустые строки (как DiagnosticText.forClipboard в 0.0.x).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn for_clipboard(report: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    for raw in report.replace("\r\n", "\n").lines() {
        let clean: String = raw
            .chars()
            .filter(|c| *c == '\t' || (!c.is_control() && *c != '\u{200B}'))
            .collect::<String>()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let clean = clean.trim();
        if !clean.is_empty() || lines.last().map(|l| !l.is_empty()).unwrap_or(false) {
            lines.push(clean.to_string());
        }
    }
    if lines.last().map(|l| l.is_empty()).unwrap_or(false) {
        lines.pop();
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn video_host_failure_is_not_hidden_by_site_success() {
        let report = verdict(
            (true, String::new()),
            (true, String::new()),
            String::new(),
            (true, String::new(), false),
            (true, "HTTP 204".to_string()),
            (false, "timeout".to_string()),
            (true, "HTTP 204".to_string()),
            (true, "HTTP 200".to_string()),
            (true, "HTTP 200".to_string()),
        );
        assert!(report.contains("googlevideo.com"));
        assert!(report.contains("fragmented ClientHello"));
    }

    #[test]
    fn clipboard_normalizes_report() {
        let input = " \t\r\n  Стратегия:\t МТС\u{a0} \r\n1. DNS: OK\r\n \r\n\t\r\n-- Вывод --\r\nдоступен\u{0}\r\n";
        assert_eq!(
            for_clipboard(input),
            "Стратегия: МТС\n1. DNS: OK\n\n-- Вывод --\nдоступен"
        );
    }

    #[test]
    fn clipboard_whitespace_only_becomes_empty() {
        assert_eq!(for_clipboard(" \t\r\n\u{200B}\n"), "");
    }

    #[test]
    fn verdict_prefers_success() {
        let v = verdict(
            (true, "".into()),
            (true, "".into()),
            String::new(),
            (true, "".into(), false),
            (true, "HTTP 204".into()),
            (true, "HTTP 200".into()),
            (false, "".into()),
            (true, "".into()),
            (true, "".into()),
        );
        assert!(v.contains("HTTP 204"));
    }

    #[test]
    fn verdict_detects_occupied_port_in_log() {
        let v = verdict(
            (true, "".into()),
            (true, "".into()),
            "proxy: bind TCP listener: Address already in use".into(),
            (true, "".into(), false),
            (false, "".into()),
            (false, "".into()),
            (false, "".into()),
            (true, "".into()),
            (true, "".into()),
        );
        assert!(v.contains("не смог занять TCP-порт"));
    }

    #[test]
    fn verdict_distinguishes_direct_and_proxy() {
        let v = verdict(
            (true, "".into()),
            (true, "".into()),
            String::new(),
            (true, "".into(), false),
            (false, "".into()),
            (false, "".into()),
            (true, "HTTP 204".into()),
            (true, "".into()),
            (true, "".into()),
        );
        assert!(v.contains("доступен напрямую, но не через прокси"));
    }

    #[test]
    fn verdict_proxy_down_mentions_error_310() {
        let v = verdict(
            (false, "".into()),
            (true, "".into()),
            String::new(),
            (true, "".into(), false),
            (false, "".into()),
            (false, "".into()),
            (false, "".into()),
            (true, "".into()),
            (false, "".into()),
        );
        assert!(v.contains("310"));
    }

    #[test]
    fn report_has_all_sections() {
        // Полный прогон на машине без резолвера: отчёт обязан собраться
        // и содержать все пункты, даже если проверки падают.
        let report = run(1, "Авто (рекомендуется)");
        for marker in [
            "== Диагностика RU_YOUT ==",
            "1. Движок обхода (лог):",
            "2. Файл /etc/resolver/youtube.com:",
            "3. Прокси RU_YOUT",
            "4. DNS через DoH-резолвер",
            "5. TCP к www.youtube.com:443",
            "6. YouTube через прокси RU_YOUT",
            "6a. YouTube видеохост googlevideo.com через прокси",
            "7. YouTube напрямую",
            "8. Контрольный сайт example.com напрямую",
            "9. Контрольный сайт example.com через прокси",
            "-- Хвост лога движка --",
            "-- Вывод --",
        ] {
            assert!(report.contains(marker), "в отчёте нет «{}»", marker);
        }
    }
}
