//! Сетевые примитивы: проверка портов, DNS-запросы, TCP-проверки.

use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::Duration;

/// Порт принимает соединения (кто именно слушает — не проверяем).
pub fn port_listening(port: u16) -> bool {
    port_listening_timeout(port, Duration::from_millis(1500))
}

pub fn port_listening_timeout(port: u16, timeout: Duration) -> bool {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    matches!(TcpStream::connect_timeout(&addr, timeout), Ok(_))
}

/// Разбирает строку lsof, пропуская служебный заголовок. Раньше
/// `port_owner` мог вернуть «COMMAND», поэтому настоящий владелец
/// порта не распознавался как движок.
fn lsof_data_line(text: &str) -> Option<&str> {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with("COMMAND"))
}

fn port_owner_with_protocol(port: u16, protocol: &str, listen_only: bool) -> Option<String> {
    let mut args = vec!["-nP".to_string(), format!("-i{}:{}", protocol, port)];
    if listen_only {
        args.push(format!("-sTCP:LISTEN"));
    }
    let out = std::process::Command::new("/usr/sbin/lsof")
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    lsof_data_line(&text).map(str::to_string)
}

/// Строка lsof для слушающего TCP-процесса порта (comm + pid + user).
/// None — lsof недоступен или данных нет.
pub fn port_owner(port: u16) -> Option<String> {
    port_owner_with_protocol(port, "TCP", true)
}

/// Строка lsof для процесса, слушающего UDP-порт. Нужна для проверки
/// противоречия «bind :53 failed, но DNS на :53 отвечает».
pub fn udp_port_owner(port: u16) -> Option<String> {
    port_owner_with_protocol(port, "UDP", false)
}

/// PID слушателя TCP-порта.
pub fn port_listener_pid(port: u16) -> Option<i32> {
    let out = std::process::Command::new("/usr/sbin/lsof")
        .args(["-nP", &format!("-iTCP:{}", port), "-sTCP:LISTEN", "-t"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with("COMMAND"))
        .and_then(|line| line.parse::<i32>().ok())
}

/// Строка lsof (comm + pid + user) похожа на наш движок.
pub fn owner_looks_like_engine(owner: &str) -> bool {
    let name = owner.split_whitespace().next().unwrap_or("");
    let base = name.rsplit('/').next().unwrap_or(name);
    base == "byedpi" || base == "ciadpi"
}

/// Порт свободен для занятия локальным слушателем.
pub fn port_is_free(port: u16) -> bool {
    match TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
        Ok(_) => true,
        Err(_) => false,
    }
}

/// Ждёт, пока порт начнёт принимать соединения.
pub fn wait_until_listening(port: u16, timeout_ms: u64) -> bool {
    let deadline = std::time::Instant::now() + Duration::from_millis(timeout_ms);
    while std::time::Instant::now() < deadline {
        if port_listening(port) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    false
}

// ---------------------------------------------------------------------------
// DNS: построение запросов и разбор ответов
// ---------------------------------------------------------------------------

/// Запрос A IN для имени (как в RU_YOUT 0.0.x).
pub fn dns_query(name: &str, id: u16) -> Vec<u8> {
    let mut d = Vec::with_capacity(name.len() + 16);
    d.push((id >> 8) as u8);
    d.push((id & 0xFF) as u8);
    d.extend_from_slice(&[0x01, 0x00]); // RD
    d.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in name.split('.') {
        d.push(label.len() as u8);
        d.extend_from_slice(label.as_bytes());
    }
    d.push(0x00);
    d.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A IN
    d
}

/// Пропускает имя в DNS-сообщении (метки или указатель), возвращает новый индекс.
pub fn skip_name(msg: &[u8], mut i: usize) -> usize {
    let n = msg.len();
    while i < n {
        let len = msg[i] as usize;
        if len == 0 {
            return i + 1;
        }
        if len & 0xC0 == 0xC0 {
            return i + 2;
        }
        i += 1 + len;
    }
    n
}

/// Извлекает A-записи из ответа.
pub fn parse_a_records(msg: &[u8]) -> Vec<String> {
    let n = msg.len();
    if n < 12 {
        return Vec::new();
    }
    let qd = ((msg[4] as usize) << 8) | msg[5] as usize;
    let an = ((msg[6] as usize) << 8) | msg[7] as usize;
    let mut i = 12;
    for _ in 0..qd {
        i = skip_name(msg, i);
        i += 4;
    }
    let mut ips = Vec::new();
    for _ in 0..an {
        if i + 12 > n {
            break;
        }
        i = skip_name(msg, i);
        if i + 10 > n {
            break;
        }
        let rtype = ((msg[i] as usize) << 8) | msg[i + 1] as usize;
        let rdlen = ((msg[i + 8] as usize) << 8) | msg[i + 9] as usize;
        i += 10;
        if rtype == 1 && rdlen == 4 && i + 4 <= n {
            ips.push(format!("{}.{}.{}.{}", msg[i], msg[i + 1], msg[i + 2], msg[i + 3]));
        }
        i += rdlen;
    }
    ips
}

/// SERVFAIL на основе запроса: QR=1, RCODE=2, только секция вопроса.
pub fn servfail(query: &[u8]) -> Vec<u8> {
    let mut msg = query.to_vec();
    if msg.len() < 12 {
        return msg;
    }
    msg[2] |= 0x80; // QR = 1
    msg[3] = (msg[3] & 0x10) | 0x82; // RA = 1, RCODE = SERVFAIL, CD сохраняем
    msg[6] = 0;
    msg[7] = 0;
    msg[8] = 0;
    msg[9] = 0;
    msg[10] = 0;
    msg[11] = 0;

    let qdcount = ((msg[4] as usize) << 8) | msg[5] as usize;
    let mut i = 12;
    let mut valid = true;
    for _ in 0..qdcount {
        while i < msg.len() {
            let len = msg[i] as usize;
            if len == 0 {
                i += 1;
                break;
            }
            if len & 0xC0 == 0xC0 {
                i += 2;
                break;
            }
            i += 1 + len;
        }
        i += 4; // QTYPE + QCLASS
        if i > msg.len() {
            valid = false;
            break;
        }
    }
    if valid && i <= msg.len() {
        msg.truncate(i);
        return msg;
    }
    msg
}

/// Один UDP-запрос к локальному резолверу; при ошибке — текст для отчёта.
pub fn query_local_dns(name: &str, port: u16) -> Result<Vec<String>, String> {
    let sock = UdpSocket::bind(("127.0.0.1", 0)).map_err(|e| format!("сокет: {}", e))?;
    sock.set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| format!("таймаут: {}", e))?;
    let query = dns_query(name, 0x4A55);
    sock.send_to(&query, ("127.0.0.1", port))
        .map_err(|e| format!("запрос не ушёл: {}", e))?;
    let mut buf = [0u8; 2048];
    let (n, _) = match sock.recv_from(&mut buf) {
        Ok(x) => x,
        Err(_) => return Err("нет ответа за 5 с — локальный резолвер может быть выключен".into()),
    };
    if n <= 12 {
        return Err("короткий ответ".into());
    }
    let rcode = buf[3] & 0x0F;
    if rcode != 0 {
        return Err(format!("DNS-ошибка rcode={}", rcode));
    }
    let ips = parse_a_records(&buf[..n]);
    if ips.is_empty() {
        return Err("ответ без адресов".into());
    }
    Ok(ips)
}

// ---------------------------------------------------------------------------
// TCP / HTTPS-проверки
// ---------------------------------------------------------------------------

/// Проверка TCP-соединения: устанавливается ли соединение вообще.
/// `dns_fail` — системный резолвер не разрешил имя.
pub fn tcp_check(host: &str, port: u16, timeout: Duration) -> (bool, String, bool) {
    let addrs = match (host, port).to_socket_addrs() {
        Ok(a) => a.collect::<Vec<_>>(),
        Err(_) => {
            return (
                false,
                "системный резолвер не разрешил имя".to_string(),
                true,
            )
        }
    };
    let addr = match addrs.iter().find(|a| a.is_ipv4()).or_else(|| addrs.first()) {
        Some(a) => *a,
        None => return (false, "нет адресов у хоста".to_string(), true),
    };
    match TcpStream::connect_timeout(&addr, timeout) {
        Ok(_) => (true, String::new(), false),
        Err(e) => {
            let text = e.to_string();
            let detail = if text.contains("timed out") || text.contains("deadline") {
                "таймаут — адрес недоступен (IP заблокирован?)".to_string()
            } else if text.contains("refused") || text.contains("reset") {
                format!("соединение сброшено ({})", text)
            } else {
                text
            };
            (false, detail, false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_shape() {
        let q = dns_query("www.youtube.com", 0x1234);
        assert_eq!(&q[0..2], &[0x12, 0x34]);
        assert_eq!(&q[2..4], &[0x01, 0x00]);
        // метка www + youtube + com + нуль + тип A + класс IN
        assert_eq!(q[12], 3);
        assert_eq!(&q[q.len() - 4..], &[0x00, 0x01, 0x00, 0x01]);
    }

    #[test]
    fn parse_a_record_response() {
        // Ответ: тот же вопрос + одна A-запись с компрессией указателем.
        let mut msg = dns_query("a.test", 7);
        msg[2] = 0x81;
        msg[3] = 0x80;
        msg[6] = 0;
        msg[7] = 1; // ANCOUNT=1
        msg.extend_from_slice(&[0xC0, 0x0C]); // имя → вопрос
        msg.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C]);
        msg.extend_from_slice(&[0x00, 0x04, 1, 2, 3, 4]);
        assert_eq!(parse_a_records(&msg), vec!["1.2.3.4"]);
    }

    #[test]
    fn servfail_keeps_question_only() {
        let mut msg = dns_query("b.test", 99);
        msg[2] = 0x01;
        // добавляем мусорную A-запись, которая должна отрезаться
        msg[7] = 1;
        msg.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 9, 9, 9, 9]);
        let out = servfail(&msg);
        assert_eq!(out[2] & 0x80, 0x80);
        assert_eq!(out[3] & 0x0F, 2);
        assert_eq!(out[7], 0); // ANCOUNT обнулён
        assert!(out.len() < msg.len());
        // длина совпадает с границей секции вопроса
        let expect_len;
        let mut i = 12;
        loop {
            let len = msg[i] as usize;
            if len == 0 {
                expect_len = i + 1 + 4;
                break;
            }
            i += 1 + len;
        }
        assert_eq!(out.len(), expect_len);
    }

    #[test]
    fn engine_owner_detection() {
        assert!(owner_looks_like_engine("byedpi"));
        assert!(owner_looks_like_engine("ciadpi"));
        assert!(owner_looks_like_engine(
            "/Applications/RU_YOUT.app/Contents/Resources/bin/byedpi  12345 user  txt"
        ));
        assert!(owner_looks_like_engine("byedpi\t678  root"));
        assert!(!owner_looks_like_engine("python3  999  user"));
        assert!(!owner_looks_like_engine("notbyedpi  1  user"));
        assert!(!owner_looks_like_engine(""));
        // lsof в тестовом окружении может отсутствовать — не паникуем.
        let _ = port_owner(1);
        let _ = port_listener_pid(1);
    }

    #[test]
    fn lsof_parser_skips_header() {
        let text = "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\nbyedpi 123 root 7u IPv4 456 0t0 LISTEN 127.0.0.1:2065\n";
        assert!(lsof_data_line(text).unwrap().starts_with("byedpi 123 root"));
        assert!(lsof_data_line("COMMAND PID USER\n").is_none());
    }

    #[test]
    fn port_checks() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(port_listening(port));
        assert!(!port_is_free(port));
        assert!(wait_until_listening(port, 500));
        drop(listener);
        std::thread::sleep(Duration::from_millis(50));
        assert!(!port_listening_timeout(port, Duration::from_millis(200)));
    }

    #[test]
    fn tcp_check_unresolvable_host() {
        let (ok, detail, dns_fail) = tcp_check(
            "definitely-not-a-host.invalid",
            443,
            Duration::from_millis(500),
        );
        assert!(!ok);
        assert!(dns_fail, "ожидалась ошибка DNS: {}", detail);
    }
}
