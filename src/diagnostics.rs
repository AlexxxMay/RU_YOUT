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

#[derive(Clone)]
struct ProbeRecord {
    label: String,
    check: (bool, String),
    trace: String,
    log: String,
}

/// Запускает проверки и возвращает готовый текст отчёта.
pub fn run(proxy_port: u16, strategy_title: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    let mut main_probes: Vec<ProbeRecord> = Vec::new();
    lines.push("== Диагностика RU_YOUT ==".to_string());
    lines.push(format!("Стратегия: {}", strategy_title));

    // Читаем оба лога: newest_log_path() Alone мог выбрать старый root-лог.
    lines.push(format!("1. Движок обхода (лог): {}", engine_log_summary()));
    let processes = engine_processes();
    lines.push(format!("1a. Процессы движка: {}", processes));
    if processes.matches("pid=").count() > 1 {
        lines.push(
            "ВНИМАНИЕ: найдено несколько процессов byedpi/ciadpi. Проверьте, не остался ли \
            старый root-движок; по одному порту нельзя определить, какой процесс обрабатывает запрос."
                .to_string(),
        );
    }

    let resolver = resolver_file_check();
    lines.push(format!("2. Файл /etc/resolver/youtube.com: {}", resolver.1));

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
                None => "OK — порт принимает соединения; владелец не виден из пользовательского \
                    контекста (это не доказывает root-запуск)".to_string(),
            }
        } else {
            "ОШИБКА — не слушает".to_string()
        }
    ));

    // Keep the actual address list, not just its formatted representation:
    // the engine currently uses the first A record, while some Google IPs may
    // behave differently on a filtered network.
    let dns_details = query_local_dns_details("www.youtube.com", dns_server::LISTEN_PORT);
    let dns = (dns_details.0, dns_details.1.clone());
    let youtube_ips = dns_details.2.clone();
    lines.push(format!(
        "4. DNS через DoH-резолвер (127.0.0.1:{}): {}",
        dns_server::LISTEN_PORT,
        format_check(&dns)
    ));

    if resolver.0 {
        let relay = query_local_dns_check("www.youtube.com", 53);
        let udp_owner = netutil::udp_port_owner(53);
        let owner_note = match udp_owner {
            Some(owner) => format!("; владелец UDP/53: {}", owner),
            None => "; владелец UDP/53 не виден из пользовательского контекста".to_string(),
        };
        lines.push(format!(
            "4a. DNS через релей (127.0.0.1:53): {}{}",
            format_check(&relay),
            owner_note
        ));
    }
    let video_dns_details = query_local_dns_details("googlevideo.com", dns_server::LISTEN_PORT);
    let video_dns = (video_dns_details.0, video_dns_details.1.clone());
    let video_ips = video_dns_details.2;
    lines.push(format!("4b. DNS googlevideo.com через DoH: {}", format_check(&video_dns)));

    let tcp = tcp_check("www.youtube.com", 443, Duration::from_secs(6));
    lines.push(format!(
        "5. TCP к www.youtube.com:443 напрямую: {}",
        if tcp.0 {
            "OK".to_string()
        } else {
            format!("ОШИБКА — {}", tcp.1)
        }
    ));
    let video_tcp = tcp_check("googlevideo.com", 443, Duration::from_secs(6));
    lines.push(format!(
        "5a. TCP к googlevideo.com:443 напрямую: {}",
        if video_tcp.0 {
            "OK".to_string()
        } else {
            format!("ОШИБКА — {}", video_tcp.1)
        }
    ));

    // Each probe snapshots both logs. The delta is attached to the exact
    // curl result, so a timeout cannot be confused with an earlier request.
    let via_proxy = if proxy.0 {
        http_probe(
            &mut main_probes,
            "6. YouTube через прокси",
            "https://www.youtube.com/generate_204",
            Some(proxy_port),
            8,
            Some(204),
            false,
            None,
        )
    } else {
        (false, "порт не слушает".to_string())
    };
    let video_via_proxy = if proxy.0 {
        http_probe(
            &mut main_probes,
            "6a. googlevideo.com через прокси",
            "https://googlevideo.com/",
            Some(proxy_port),
            8,
            None,
            true,
            None,
        )
    } else {
        (false, "порт не слушает".to_string())
    };
    let direct = http_probe(
        &mut main_probes,
        "7. YouTube напрямую",
        "https://www.youtube.com/generate_204",
        None,
        8,
        Some(204),
        false,
        None,
    );
    let video_direct = http_probe(
        &mut main_probes,
        "7a. googlevideo.com напрямую",
        "https://googlevideo.com/",
        None,
        8,
        None,
        true,
        None,
    );

    // If hostname-based TLS fails, try every A record directly. --resolve
    // preserves the original Host/SNI and therefore tests the IP, not a new
    // certificate identity. Stop at the first success to keep the report fast.
    let mut youtube_ip_probes = Vec::new();
    if !youtube_ips.is_empty() && (!direct.0 || !via_proxy.0) {
        for ip in youtube_ips {
            let check = http_probe(
                &mut youtube_ip_probes,
                &format!("прямой HTTPS www.youtube.com через {}", ip),
                "https://www.youtube.com/generate_204",
                None,
                4,
                None,
                true,
                Some(ip.as_str()),
            );
            if check.0 {
                break;
            }
        }
    }
    let mut video_ip_probes = Vec::new();
    if !video_ips.is_empty() && (!video_direct.0 || !video_via_proxy.0) {
        for ip in video_ips {
            let check = http_probe(
                &mut video_ip_probes,
                &format!("прямой HTTPS googlevideo.com через {}", ip),
                "https://googlevideo.com/",
                None,
                4,
                None,
                true,
                Some(ip.as_str()),
            );
            if check.0 {
                break;
            }
        }
    }

    let control = http_probe(
        &mut main_probes,
        "8. example.com напрямую",
        "https://example.com/",
        None,
        8,
        None,
        false,
        None,
    );
    let control_via_proxy = if proxy.0 {
        http_probe(
            &mut main_probes,
            "9. example.com через прокси",
            "https://example.com/",
            Some(proxy_port),
            8,
            None,
            false,
            None,
        )
    } else {
        (false, "порт не слушает".to_string())
    };

    lines.push(format!("6. YouTube через прокси RU_YOUT: {}", format_check(&via_proxy)));
    lines.push(format!(
        "6a. YouTube видеохост googlevideo.com через прокси: {}",
        format_check(&video_via_proxy)
    ));
    if !youtube_ip_probes.is_empty() {
        lines.push("6b. Прямой HTTPS www.youtube.com по каждому DNS-адресу (первый OK останавливает):".to_string());
        for probe in &youtube_ip_probes {
            lines.push(format!("  {}: {}", probe.label, format_check(&probe.check)));
        }
    }
    lines.push(format!("7. YouTube напрямую (без прокси): {}", format_check(&direct)));
    lines.push(format!("7a. googlevideo.com напрямую: {}", format_check(&video_direct)));
    if !video_ip_probes.is_empty() {
        lines.push("7b. Прямой HTTPS googlevideo.com по каждому DNS-адресу (первый OK останавливает):".to_string());
        for probe in &video_ip_probes {
            lines.push(format!("  {}: {}", probe.label, format_check(&probe.check)));
        }
    }
    lines.push(format!("8. Контрольный сайт example.com напрямую: {}", format_check(&control)));
    lines.push(format!(
        "9. Контрольный сайт example.com через прокси: {}",
        format_check(&control_via_proxy)
    ));

    lines.push(String::new());
    lines.push("-- Подробности curl и логи каждого запроса --".to_string());
    for probe in &main_probes {
        lines.push(format!("[{}] {}", probe.label, probe.check.1));
        if !probe.trace.is_empty() {
            lines.push(indent(&probe.trace));
        }
        if !probe.log.is_empty() {
            lines.push(indent(&probe.log));
        }
    }

    // Хвост лога читается ПОСЛЕ всех запросов. Оба файла показаны с метками,
    // чтобы не смешивать старый root-сеанс и текущий пользовательский.
    let log_tail = engine_log_tail(140);
    lines.push(String::new());
    lines.push("-- Хвост лога движка -- (root и user)".to_string());
    lines.push(log_tail.clone());
    lines.push(String::new());
    lines.push("-- Вывод --".to_string());
    // Do not let an alert from an old root session override the result of the
    // current probes. Fall back to the full tail only when no probe produced
    // any new log lines (for example, startup failed before the first request).
    let current_log = main_probes
        .iter()
        .map(|probe| probe.log.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let verdict_log = if current_log.trim().is_empty() {
        log_tail.clone()
    } else {
        current_log
    };
    let mut result = verdict(
        proxy,
        dns,
        verdict_log,
        tcp,
        via_proxy,
        video_via_proxy,
        direct,
        control,
        control_via_proxy,
    );
    result = add_ip_matrix_verdict(result, &youtube_ip_probes, &video_ip_probes);
    lines.push(result);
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

#[derive(Clone, Default)]
struct EngineLogSnapshot {
    root: String,
    user: String,
}

fn read_log(path: &str) -> String {
    std::fs::read(path)
        .map(|bytes| String::from_utf8_lossy(&bytes).to_string())
        .unwrap_or_default()
}

fn engine_log_snapshot() -> EngineLogSnapshot {
    EngineLogSnapshot {
        root: read_log(engine::ROOT_LOG),
        user: read_log(engine::USER_LOG),
    }
}

fn tail_chars(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_string();
    }
    format!("…{}", text.chars().skip(count - max_chars).collect::<String>())
}

fn indent(text: &str) -> String {
    text.lines()
        .map(|line| format!("  {}", line))
        .collect::<Vec<_>>()
        .join("\n")
}

fn log_delta(before: &EngineLogSnapshot) -> String {
    let after = engine_log_snapshot();
    let mut lines = Vec::new();
    for (label, old, new) in [
        ("root", &before.root, &after.root),
        ("user", &before.user, &after.user),
    ] {
        let added: String = if old.is_empty() {
            new.to_string()
        } else if let Some(rest) = new.strip_prefix(old.as_str()) {
            rest.to_string()
        } else {
            // The engine was restarted and truncated its log. Keep the new
            // tail rather than incorrectly reporting no events.
            tail_chars(new, 16 * 1024)
        };
        let recent: Vec<&str> = added
            .lines()
            .filter(|line| !line.trim().is_empty())
            .collect();
        let start = recent.len().saturating_sub(18);
        for line in &recent[start..] {
            lines.push(format!("[{}] {}", label, line));
        }
    }
    tail_chars(&lines.join("\n"), 7000)
}

fn engine_processes() -> String {
    let output = match Command::new("/bin/ps")
        .args(["-ax", "-o", "pid=,user=,comm="])
        .output()
    {
        Ok(output) if output.status.success() => output,
        _ => return "ps недоступен; PID-файлы: root={}, user={}".to_string(),
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let mut found = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 {
            continue;
        }
        let comm = fields[2..].join(" ");
        if engine::comm_is_engine(&comm) {
            found.push(format!("pid={} user={} {}", fields[0], fields[1], comm));
        }
    }
    if found.is_empty() {
        format!(
            "byedpi/ciadpi не найдены; PID-файлы: root={}, user={}",
            read_log(engine::ROOT_PID).trim().to_string(),
            read_log(engine::USER_PID).trim().to_string()
        )
    } else {
        found.join("; ")
    }
}

/// Сводка по событиям DNS-релея и движка. Both files are inspected because
/// an old root process can leave a bind error while a new user process works.
fn engine_log_summary() -> String {
    let logs = engine_log_snapshot();
    if logs.root.is_empty() && logs.user.is_empty() {
        return "логи root/user движка недоступны или пусты".to_string();
    }
    let text = format!("{}\n{}", logs.root, logs.user);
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
    let debug_events = text
        .lines()
        .filter(|l| {
            l.contains("resolve:") || l.contains("new conn:") || l.contains("desync TCP:")
                || l.contains("tls-recv:")
        })
        .count();

    let mut parts: Vec<String> = Vec::new();
    parts.push(match (relay_ok, relay_fail) {
        (true, true) => "в обоих логах есть bind :53 и успешный релей — возможны несколько запусков; см. процессы и метки root/user".to_string(),
        (true, false) => "DNS-релей активен (root)".to_string(),
        (false, true) => "релей :53 не смог занять порт; ответ на UDP/53 нужно сверить с владельцем порта".to_string(),
        (false, false) => "в логе нет подтверждения запуска DNS-релея".to_string(),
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
        parts.push("fake-сегментов в логе нет (стратегия без fake или TLS-соединений не было)".to_string());
    }
    if debug_events == 0 {
        parts.push("подробных resolve/connect/desync/TLS событий нет — нужен перезапуск движка новой сборкой с -x 1".to_string());
    } else {
        parts.push(format!("подробных событий движка: {}", debug_events));
    }
    if not_resolved > 0 {
        parts.push(format!("ошибок резолвинга: {}", not_resolved));
    }
    parts.join("; ")
}

fn engine_log_tail(max_lines: usize) -> String {
    let logs = engine_log_snapshot();
    if logs.root.is_empty() && logs.user.is_empty() {
        return "(логи пусты)".to_string();
    }
    let mut lines = Vec::new();
    for (label, text) in [("root", logs.root), ("user", logs.user)] {
        if text.is_empty() {
            continue;
        }
        let recent: Vec<&str> = text.lines().filter(|line| !line.trim().is_empty()).collect();
        let start = recent.len().saturating_sub(max_lines / 2);
        lines.push(format!("[{}]", label));
        lines.extend(recent[start..].iter().map(|line| line.to_string()));
    }
    if lines.is_empty() {
        "(логи пусты)".to_string()
    } else {
        lines.join("\n")
    }
}

/// Проверка локального резолвера UDP-запросом.
fn query_local_dns_details(name: &str, port: u16) -> (bool, String, Vec<String>) {
    match netutil::query_local_dns(name, port) {
        Ok(ips) => (true, format!("{} → {}", name, ips.join(", ")), ips),
        Err(detail) => (false, detail, Vec::new()),
    }
}

fn query_local_dns_check(name: &str, port: u16) -> (bool, String) {
    let (ok, detail, _) = query_local_dns_details(name, port);
    (ok, detail)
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
    let (ok, detail, _) = http_check_detailed(url, proxy, timeout, expected, allow_any_http, None);
    (ok, detail)
}

fn curl_resolve_arg(url: &str, ip: &str) -> Option<String> {
    let authority = url.strip_prefix("https://")?.split('/').next()?;
    let (host, port) = match authority.rsplit_once(':') {
        Some(parts) => parts,
        None => (authority, "443"),
    };
    Some(format!("{}:{}:{}", host, port, ip))
}

/// Returns the ordinary result plus a bounded, privacy-conscious curl trace.
/// The trace is important here: exit 28 alone does not say whether CONNECT,
/// TCP, or the TLS handshake timed out.
fn http_check_detailed(
    url: &str,
    proxy: Option<u16>,
    timeout: u32,
    expected: Option<u16>,
    allow_any_http: bool,
    resolve_ip: Option<&str>,
) -> (bool, String, String) {
    let mut cmd = Command::new(curl_binary());
    cmd.arg("-sS")
        .arg("-v")
        .arg("--max-time")
        .arg(timeout.to_string())
        .arg("-o")
        .arg("/dev/null")
        .arg("-w")
        .arg(concat!(
            "\nRU_YOUT_HTTP=%{http_code}",
            "\nRU_YOUT_REMOTE=%{remote_ip}:%{remote_port}",
            "\nRU_YOUT_TIMES=connect:%{time_connect};app:%{time_appconnect};total:%{time_total}\n"
        ));
    if let Some(ip) = resolve_ip {
        if let Some(arg) = curl_resolve_arg(url, ip) {
            cmd.arg("--resolve").arg(arg);
        }
    }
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
    cmd.stdin(Stdio::null());
    let output = match cmd.output() {
        Ok(output) => output,
        Err(error) => {
            let detail = format!("curl: {}", error);
            return (false, detail.clone(), detail);
        }
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let mut http_code: u16 = 0;
    let mut metrics = String::new();
    for line in stdout.lines() {
        if let Some(value) = line.strip_prefix("RU_YOUT_HTTP=") {
            http_code = value.trim().parse().unwrap_or(0);
        } else if line.starts_with("RU_YOUT_REMOTE=") || line.starts_with("RU_YOUT_TIMES=") {
            if !metrics.is_empty() {
                metrics.push(';');
            }
            metrics.push_str(line);
        }
    }
    let trace = curl_trace(&stderr, &metrics);
    if output.status.success() && http_code != 0 {
        let ok = if allow_any_http {
            true
        } else {
            match expected {
                Some(want) => http_code == want,
                None => (200..400).contains(&http_code),
            }
        };
        return (ok, format!("HTTP {}", http_code), trace);
    }
    let curl_code = output.status.code().unwrap_or(-1);
    (
        false,
        curl_error_with_trace(curl_code, &trace, proxy.is_some()),
        trace,
    )
}

fn curl_trace(stderr: &str, metrics: &str) -> String {
    let mut lines = Vec::new();
    for raw in stderr.lines() {
        let line = raw.trim_end();
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.contains("proxy env variable")
            || trimmed.contains("Authorization:")
            || trimmed.contains("Cookie:")
        {
            continue;
        }
        // Request/response headers other than CONNECT and the HTTP status are
        // not needed and may contain credentials. Keep all diagnostic '*' and
        // curl error lines, which contain the TLS/alert/timeout evidence.
        if (trimmed.starts_with("> ") || trimmed.starts_with("< "))
            && !trimmed.starts_with("> CONNECT")
            && !trimmed.starts_with("< HTTP")
        {
            continue;
        }
        lines.push(line.to_string());
    }
    let mut text = String::new();
    if !metrics.is_empty() {
        text.push_str("metrics: ");
        text.push_str(metrics);
        text.push('\n');
    }
    text.push_str(&lines.join("\n"));
    tail_chars(text.trim(), 5000).to_string()
}

fn http_probe(
    probes: &mut Vec<ProbeRecord>,
    label: &str,
    url: &str,
    proxy: Option<u16>,
    timeout: u32,
    expected: Option<u16>,
    allow_any_http: bool,
    resolve_ip: Option<&str>,
) -> (bool, String) {
    let before = engine_log_snapshot();
    let (ok, detail, trace) =
        http_check_detailed(url, proxy, timeout, expected, allow_any_http, resolve_ip);
    let log = log_delta(&before);
    let check = (ok, detail);
    probes.push(ProbeRecord {
        label: label.to_string(),
        check: check.clone(),
        trace,
        log,
    });
    check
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

fn curl_error_with_trace(code: i32, trace: &str, via_proxy: bool) -> String {
    let lower = trace.to_lowercase();
    let tls_started = lower.contains("tls") || lower.contains("ssl") || lower.contains("alpn");
    let tcp_connected = lower.contains("connected to") || lower.contains("connect to");
    let certificate_error = lower.contains("ssl certificate")
        || lower.contains("certificate verify failed")
        || lower.contains("certificate problem")
        || lower.contains("hostname mismatch")
        || lower.contains("unable to get local issuer")
        || lower.contains("self-signed certificate")
        || lower.contains("certificate has expired");
    if certificate_error {
        return "TLS-сертификат не прошёл проверку (доверие или имя хоста). \
            Смотрите subject/SAN и строку certificate в curl trace: это отдельный сбой TLS, \
            а не результат проверки TCP или DNS."
            .to_string();
    }
    match code {
        7 if via_proxy => "локальный прокси отклонил соединение".to_string(),
        28 if via_proxy && !tls_started
            && (lower.contains("proxy connect") || lower.contains("connect to 127.0.0.1")) =>
        {
            "таймаут при CONNECT к локальному прокси (до TLS)".to_string()
        }
        28 if tls_started => "таймаут во время TLS handshake".to_string(),
        28 if tcp_connected => {
            "таймаут после TCP-подключения, до завершения TLS handshake".to_string()
        }
        28 => "таймаут".to_string(),
        35 | 51 | 60 | 77 | 82 | 91 => {
            if tls_started {
                "TLS-ошибка handshake (точная строка — в curl trace)".to_string()
            } else {
                curl_error(code)
            }
        }
        56 if tls_started => "TLS-соединение сброшено (точная строка — в curl trace)".to_string(),
        _ => curl_error(code),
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

fn tls_heads(log: &str) -> Vec<String> {
    log.lines()
        .filter(|line| line.contains("tls-recv:"))
        .filter_map(|line| line.split("head=").nth(1))
        .map(|head| head.chars().take_while(|c| c.is_ascii_hexdigit()).collect())
        .collect()
}

fn add_ip_matrix_verdict(
    base: String,
    youtube: &[ProbeRecord],
    video: &[ProbeRecord],
) -> String {
    for (name, probes) in [("www.youtube.com", youtube), ("googlevideo.com", video)] {
        if let Some(probe) = probes.iter().find(|probe| probe.check.0) {
            return format!(
                "Прямой HTTPS {} прошёл через {} ({}). Движок может выбирать другой, первый DNS-адрес; сверьте его new conn addr с этим списком.\n{}",
                name, probe.label, probe.check.1, base
            );
        }
        if !probes.is_empty() {
            return format!(
                "Все проверенные прямые HTTPS-адреса {} не прошли. Это не доказывает, что виноват только RU_YOUT proxy: сбой может быть на прямом TLS-пути, в DNS или на middlebox; смотрите точные curl trace.\n{}",
                name, base
            );
        }
    }
    base
}

fn is_tls_failure_detail(detail: &str) -> bool {
    let lower = detail.to_lowercase();
    lower.contains("tls")
        || lower.contains("таймаут")
        || lower.contains("соединение сброшено")
        || lower.contains("curl error")
}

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
    let tls_heads = tls_heads(&log_tail);
    if tls_heads.iter().any(|head| head.starts_with("4854")) {
        return "В TLS-поток попал HTTP-ответ (первые байты 48 54 ...). Это признак повторного CONNECT/HTTP response внутри туннеля, а не обычного TLS alert.".to_string();
    }
    if tls_heads.iter().any(|head| head.starts_with("1503")) {
        return "Движок видит TLS alert (первые байты 15 03 ...). Сверьте direct IP-матрицу: если она тоже падает, проблема не только в прокси; если direct работает, проверяйте изменённый ClientHello и авто-reconnect.".to_string();
    }
    if via_proxy.1.contains("сертификат")
        || video_via_proxy.1.contains("сертификат")
        || direct.1.contains("сертификат")
    {
        return "В отчёте обнаружена ошибка проверки TLS-сертификата. Смотрите subject/SAN \
и строку certificate в curl trace (пункты 6–7): возможно, middlebox или upstream возвращает \
другой сертификат. Это нужно проверять отдельно от TCP/DNS и не делать вывод только по alert."
            .to_string();
    }
    if via_proxy.0 && !video_via_proxy.0 {
        return format!(
            "Сайт YouTube через прокси доступен, но видеохост googlevideo.com не прошёл проверку: {}. \
Это отделяет проблему видео от загрузки сайта/thumbnails. Сравните прямой TLS и TLS через прокси, \
проверьте изменённый ClientHello и IPv4-only; отправьте пункт 6a, trace и хвост лога.",
            video_via_proxy.1
        );
    }
    if via_proxy.0 {
        return "Проверочный запрос YouTube через прокси RU_YOUT вернул HTTP 204, а видеохост \
googlevideo.com также ответил. Если видео всё равно не грузятся, проверьте range-запросы и \
отдельный TLS-трафик видеохоста; этот отчёт не доказывает причину сбоя."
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
    if !direct.0 && tcp.0 && control.0 && is_tls_failure_detail(&direct.1) {
        let proxy_note = if via_proxy.0 {
            "Через прокси проверочный запрос YouTube прошёл."
        } else {
            "Через прокси проверочный запрос YouTube также не прошёл."
        };
        return format!(
            "Прямой TCP к YouTube установлен, но прямой HTTPS падает на TLS-этапе: {}. \
{} Сравнение прямого и проксированного путей по пунктам 6–7 нужно для локализации сбоя; \
этот результат сам по себе не доказывает дефект движка RU_YOUT.",
            direct.1, proxy_note
        );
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
    fn certificate_failure_is_called_out_separately() {
        let detail = curl_error_with_trace(
            60,
            "* SSL certificate verify result: unable to get local issuer certificate\n* subject: CN=www.google.com\n",
            true,
        );
        assert!(detail.contains("сертификат"));
        assert!(detail.contains("subject/SAN"));
    }

    #[test]
    fn direct_tcp_success_does_not_hide_tls_failure() {
        let report = verdict(
            (true, String::new()),
            (true, String::new()),
            String::new(),
            (true, String::new(), false),
            (false, "таймаут во время TLS handshake".to_string()),
            (false, "таймаут во время TLS handshake".to_string()),
            (false, "таймаут во время TLS handshake".to_string()),
            (true, "HTTP 200".to_string()),
            (true, "HTTP 200".to_string()),
        );
        assert!(report.contains("TLS-этапе"));
        assert!(report.contains("не доказывает дефект движка"));
    }

    #[test]
    fn curl_resolve_preserves_host_and_sni() {
        assert_eq!(
            curl_resolve_arg("https://www.youtube.com/generate_204", "142.251.153.4"),
            Some("www.youtube.com:443:142.251.153.4".to_string())
        );
        assert_eq!(curl_resolve_arg("http://example.com/", "192.0.2.1"), None);
    }

    #[test]
    fn curl_trace_keeps_tls_but_hides_proxy_credentials() {
        let trace = curl_trace(
            "* Uses proxy env variable https_proxy == 'http://user:secret@proxy'\n* TLS alert received\ncurl: (35) TLS error\n> GET /private HTTP/1.1\n",
            "RU_YOUT_HTTP=000",
        );
        assert!(trace.contains("TLS alert received"));
        assert!(trace.contains("curl: (35)"));
        assert!(!trace.contains("secret"));
        assert!(!trace.contains("/private"));
    }

    #[test]
    fn tls_heads_detect_alert_and_http_response() {
        let heads = tls_heads(
            "[root] tls-recv: fd=8, n=7, head=150303000202460\n[user] tls-recv: fd=9, n=17, head=48545450302e31",
        );
        assert!(heads.iter().any(|head| head.starts_with("1503")));
        assert!(heads.iter().any(|head| head.starts_with("4854")));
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
