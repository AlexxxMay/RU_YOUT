//! Клиент DNS-over-HTTPS через `/usr/bin/curl`.
//!
//! Почему curl, а не встроенная TLS-библиотека (правило «Надёжность»):
//! в песочнице и в системе нет доступа к crates.io, а macOS поставляет
//! curl из коробки. Запросы идут **напрямую**, мимо системного прокси
//! (`--noproxy '*'`): иначе возможна взаимоблокировка «резолвер ↔
//! движок», описанная в RU_YOUT 0.0.12. Если провайдер блокирует один
//! DoH-сервис, запрос уходит следующему по цепочке; удавшийся запоминается.

use crate::admin;
use crate::netutil;
use std::collections::HashMap;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const CACHE_TTL: Duration = Duration::from_secs(60);
const CACHE_MAX: usize = 512;
const CURL_TIMEOUT_SECS: &str = "4";

pub struct DohClient {
    /// Цепочка эндпоинтов: выбранный пользователем и запасные.
    endpoints: Vec<String>,
    preferred: Mutex<usize>,
    cache: Mutex<HashMap<Vec<u8>, (Vec<u8>, Instant)>>,
}

impl DohClient {
    pub fn new(mode: &str) -> DohClient {
        let mut endpoints = Vec::new();
        if let Some(primary) = admin::doh_endpoint(mode) {
            endpoints.push(primary.to_string());
        }
        for fallback in admin::doh_fallbacks(mode) {
            endpoints.push(fallback.to_string());
        }
        if endpoints.is_empty() {
            // Резолвер без DoH не запускается; страховка на случай ошибки
            // конфигурации — цепочка Cloudflare → Google → Яндекс.
            endpoints = vec![
                "https://cloudflare-dns.com/dns-query".to_string(),
                "https://dns.google/dns-query".to_string(),
                "https://common.dot.dns.yandex.net/dns-query".to_string(),
            ];
        }
        DohClient {
            endpoints,
            preferred: Mutex::new(0),
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Клиент с явным списком эндпоинтов (используется тестами).
    #[cfg(test)]
    pub fn with_endpoints(endpoints: Vec<String>) -> DohClient {
        DohClient {
            endpoints: if endpoints.is_empty() {
                vec!["https://cloudflare-dns.com/dns-query".to_string()]
            } else {
                endpoints
            },
            preferred: Mutex::new(0),
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Пересылает DNS-запрос по цепочке DoH-провайдеров; при полном
    /// отказе — SERVFAIL, чтобы резолвер не ждал.
    pub fn resolve(&self, query: &[u8]) -> Vec<u8> {
        if let Some(hit) = self.cache_get(query) {
            return hit;
        }
        let order = self.chain_order();
        for url in order {
            if let Some(answer) = doh_post(&url, query) {
                self.cache_put(query, &answer);
                self.mark_preferred(&url);
                return answer;
            }
        }
        netutil::servfail(query)
    }

    fn chain_order(&self) -> Vec<String> {
        let preferred = *self.preferred.lock().unwrap();
        let n = self.endpoints.len();
        let start = preferred.min(n.saturating_sub(1));
        let mut order = Vec::with_capacity(n);
        for i in 0..n {
            order.push(self.endpoints[(start + i) % n].clone());
        }
        order
    }

    fn mark_preferred(&self, url: &str) {
        if let Some(idx) = self.endpoints.iter().position(|e| e == url) {
            *self.preferred.lock().unwrap() = idx;
        }
    }

    /// Ключ кэша — тело запроса без идентификатора: id меняется от
    /// запроса к запросу, остальное (флаги, имя, тип) — нет.
    fn cache_key(query: &[u8]) -> Option<Vec<u8>> {
        if query.len() < 12 {
            return None;
        }
        Some(query[2..].to_vec())
    }

    fn cache_get(&self, query: &[u8]) -> Option<Vec<u8>> {
        let key = Self::cache_key(query)?;
        let cache = self.cache.lock().unwrap();
        if let Some((answer, at)) = cache.get(&key) {
            if at.elapsed() < CACHE_TTL && answer.len() >= 2 && query.len() >= 2 {
                let mut fresh = answer.clone();
                fresh[0] = query[0];
                fresh[1] = query[1];
                return Some(fresh);
            }
        }
        None
    }

    fn cache_put(&self, query: &[u8], answer: &[u8]) {
        let key = match Self::cache_key(query) {
            Some(k) => k,
            None => return,
        };
        if answer.len() < 12 {
            return;
        }
        let mut cache = self.cache.lock().unwrap();
        if cache.len() >= CACHE_MAX {
            cache.clear();
        }
        cache.insert(key, (answer.to_vec(), Instant::now()));
    }

    #[cfg(test)]
    pub fn cache_len(&self) -> usize {
        self.cache.lock().unwrap().len()
    }
}

/// Один DoH-запрос (POST, binary). Возвращает ответ только при валидности.
pub fn doh_post(url: &str, query: &[u8]) -> Option<Vec<u8>> {
    let curl = curl_path();
    let mut child = Command::new(&curl)
        .args([
            "-sS",
            "--max-time",
            CURL_TIMEOUT_SECS,
            "--noproxy",
            "*",
            "-H",
            "Content-Type: application/dns-message",
            "-H",
            "Accept: application/dns-message",
            "--data-binary",
            "@-",
            url,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    {
        let stdin = child.stdin.as_mut()?;
        stdin.write_all(query).ok()?;
    }
    let output = child.wait_with_output().ok()?;
    if !output.status.success() || output.stdout.len() < 12 {
        return None;
    }
    let resp = output.stdout;
    // Ответ должен быть ответом (QR=1).
    if resp[2] & 0x80 == 0 {
        return None;
    }
    Some(resp)
}

fn curl_path() -> String {
    if std::path::Path::new("/usr/bin/curl").exists() {
        "/usr/bin/curl".to_string()
    } else {
        "curl".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read};
    use std::net::TcpListener;

    /// Минимальный HTTP-сервер: принимает POST, отдаёт фиксированный ответ.
    fn spawn_fixture(response: Vec<u8>) -> (String, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming().take(1) {
                let mut stream = match stream {
                    Ok(s) => s,
                    Err(_) => break,
                };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    match reader.read_line(&mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                    let lower = line.to_ascii_lowercase();
                    if lower.starts_with("content-length:") {
                        content_len = lower
                            .trim_start_matches("content-length:")
                            .trim()
                            .parse()
                            .unwrap_or(0);
                    }
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                }
                let mut body = vec![0u8; content_len];
                if reader.read_exact(&mut body).is_err() {
                    continue;
                }
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    response.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&response);
            }
        });
        (format!("http://{}/dns-query", addr), handle)
    }

    fn canned_response(query: &[u8]) -> Vec<u8> {
        let mut resp = query.to_vec();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6] = 0;
        resp[7] = 1;
        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 9, 9, 9, 9]);
        resp
    }

    #[test]
    fn doh_post_roundtrip_and_cache() {
        let query = netutil::dns_query("cache.test", 0x1111);
        let response = canned_response(&query);
        let (url, handle) = spawn_fixture(response.clone());

        let client = DohClient::with_endpoints(vec![url]);
        let answer = client.resolve(&query);
        assert_eq!(answer, response, "ответ DoH должен дойти без изменений");
        assert_eq!(client.cache_len(), 1);

        // Второй запрос с другим id должен отдаваться из кэша (сервер
        // принимает ограниченное число соединений — убиваем его сразу).
        let mut query2 = query.clone();
        query2[1] = 0x22;
        let cached = client.resolve(&query2);
        assert_eq!(&cached[0..2], &[0x11, 0x22], "id подменяется на клиентский");
        assert_eq!(&cached[12..], &response[12..]);
        drop(client);
        let _ = handle.join();
    }

    #[test]
    fn doh_failure_falls_back_to_servfail() {
        // Недоступный эндпоинт → SERVFAIL, а не пустой ответ.
        let client =
            DohClient::with_endpoints(vec!["http://127.0.0.1:1/dns-query".to_string()]);
        let query = netutil::dns_query("fail.test", 5);
        let answer = client.resolve(&query);
        assert_eq!(answer[3] & 0x0F, 2, "ожидался SERVFAIL");
    }

    #[test]
    fn chain_prefers_working_endpoint() {
        let query = netutil::dns_query("chain.test", 0x3333);
        let (good_url, handle) = spawn_fixture(canned_response(&query));
        let client = DohClient::with_endpoints(vec![
            "http://127.0.0.1:1/dns-query".to_string(),
            good_url.clone(),
        ]);
        let answer = client.resolve(&query);
        assert_eq!(answer[3] & 0x0F, 0, "второй эндпоинт должен ответить");
        assert_eq!(
            *client.preferred.lock().unwrap(),
            1,
            "работающий провайдер запоминается"
        );
        let _ = handle.join();
    }
}
