//! Локальный DNS-резолвер (127.0.0.1:5300) с пересылкой через DoH.
//!
//! Провайдеры перехватывают обычные DNS-запросы на порту 53 и подменяют
//! ответы — тогда YouTube показывает «нет подключения к интернету».
//! Этот резолвер слушает 127.0.0.1:5300 и пересылает каждый запрос по
//! HTTPS выбранному DNS-серверу: провайдер видит только зашифрованный
//! трафик. macOS направляет запросы сюда через файлы /etc/resolver
//! (см. admin::DOH_DOMAINS), а DNS-релей движка (порт 53) — когда
//! движок запущен от root.
//!
//! Порт 5353 занят системным mDNSResponder — используем 5300.

use crate::doh::DohClient;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub const LISTEN_PORT: u16 = 5300;

pub struct DnsServer {
    generation: Arc<AtomicU64>,
}

impl DnsServer {
    /// Запускает UDP- и TCP-слушатели на 127.0.0.1:5300.
    pub fn start(client: Arc<DohClient>) -> Result<DnsServer, String> {
        // Сначала дожидаемся выхода потоков прошлого экземпляра: их
        // сокеты ещё держат порт до смены поколения (до ~1 с).
        if !Self::wait_stopped(2500) {
            return Err(format!(
                "DNS-резолвер: порт {} ещё занят предыдущим экземпляром",
                LISTEN_PORT
            ));
        }
        let generation = Arc::new(AtomicU64::new(1));
        // Поколение фиксируем ДО запуска потоков: если stop() успеет пройти
        // раньше, чем поток стартует, поток не должен считать новое
        // поколение «своим» (иначе цикл не завершится никогда).
        let expected = generation.load(Ordering::SeqCst);
        let gen = generation.clone();

        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, LISTEN_PORT))
            .map_err(|e| format!("DNS-резолвер не смог занять UDP-порт {}: {}", LISTEN_PORT, e))?;
        udp.set_read_timeout(Some(Duration::from_secs(1)))
            .map_err(|e| format!("UDP-таймаут: {}", e))?;

        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, LISTEN_PORT))
            .map_err(|e| format!("DNS-резолвер не смог занять TCP-порт {}: {}", LISTEN_PORT, e))?;
        tcp.set_nonblocking(true)
            .map_err(|e| format!("TCP nonblocking: {}", e))?;

        let udp_client = client.clone();
        let udp_gen = gen.clone();
        std::thread::Builder::new()
            .name("ru-yout-dns-udp".into())
            .spawn(move || udp_loop(udp, udp_client, udp_gen, expected))
            .map_err(|e| format!("поток UDP: {}", e))?;

        let tcp_client = client;
        let tcp_gen = generation.clone();
        std::thread::Builder::new()
            .name("ru-yout-dns-tcp".into())
            .spawn(move || tcp_loop(tcp, tcp_client, tcp_gen, expected))
            .map_err(|e| format!("поток TCP: {}", e))?;

        Ok(DnsServer { generation })
    }

    /// Останавливает резолвер: циклы завершаются после смены поколения
    /// (дескрипторы освобождаются потоками в течение ~1 с).
    pub fn stop(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
    }

    /// Ждёт, пока порт 5300 полностью освободится (UDP и TCP).
    pub fn wait_stopped(timeout_ms: u64) -> bool {
        let deadline = std::time::Instant::now() + Duration::from_millis(timeout_ms);
        loop {
            let udp_free =
                UdpSocket::bind((Ipv4Addr::LOCALHOST, LISTEN_PORT)).is_ok();
            let tcp_free =
                TcpListener::bind((Ipv4Addr::LOCALHOST, LISTEN_PORT)).is_ok();
            if udp_free && tcp_free {
                return true;
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

impl Drop for DnsServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn alive(gen: &Arc<AtomicU64>, expected: u64) -> bool {
    gen.load(Ordering::SeqCst) == expected
}

fn udp_loop(sock: UdpSocket, client: Arc<DohClient>, gen: Arc<AtomicU64>, expected: u64) {
    let sock = Arc::new(sock);
    let mut buf = [0u8; 65535];
    while alive(&gen, expected) {
        let (n, from) = match sock.recv_from(&mut buf) {
            Ok(x) => x,
            Err(_) => continue, // таймаут или закрытие сокета
        };
        if n < 12 {
            continue;
        }
        let query = buf[..n].to_vec();
        // Каждый запрос в своём потоке: медленный DoH не задерживает
        // приём следующих запросов (кэш отвечает мгновенно).
        let fallback = (client.clone(), gen.clone(), sock.clone(), query.clone());
        let spawned = std::thread::Builder::new()
            .name("ru-yout-dns-udp-q".into())
            .spawn({
                let client = client.clone();
                let gen = gen.clone();
                let sock = sock.clone();
                let query = query.clone();
                move || {
                    let answer = client.resolve(&query);
                    if alive(&gen, expected) {
                        let _ = sock.send_to(&answer, from);
                    }
                }
            });
        if spawned.is_err() {
            // Потоки кончились — отвечаем синхронно, чтобы DNS не вставал.
            let (client, gen, sock, query) = fallback;
            let answer = client.resolve(&query);
            if alive(&gen, expected) {
                let _ = sock.send_to(&answer, from);
            }
        }
    }
}

fn tcp_loop(listener: TcpListener, client: Arc<DohClient>, gen: Arc<AtomicU64>, expected: u64) {
    while alive(&gen, expected) {
        match listener.accept() {
            Ok((stream, _)) => {
                let client = client.clone();
                let gen = gen.clone();
                let _ = std::thread::Builder::new()
                    .name("ru-yout-dns-tcp-conn".into())
                    .spawn(move || {
                        let _ = serve_tcp(stream, &client, &gen, expected);
                    });
            }
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
}

fn serve_tcp(
    mut stream: TcpStream,
    client: &DohClient,
    gen: &Arc<AtomicU64>,
    expected: u64,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    loop {
        let mut len_buf = [0u8; 2];
        read_exact(&mut stream, &mut len_buf)?;
        let len = ((len_buf[0] as usize) << 8) | len_buf[1] as usize;
        if len == 0 || len > 65535 {
            return Ok(());
        }
        let mut query = vec![0u8; len];
        read_exact(&mut stream, &mut query)?;
        if !alive(gen, expected) {
            return Ok(());
        }
        let answer = client.resolve(&query);
        let mut out = Vec::with_capacity(2 + answer.len());
        out.push(((answer.len() >> 8) & 0xFF) as u8);
        out.push((answer.len() & 0xFF) as u8);
        out.extend_from_slice(&answer);
        stream.write_all(&out)?;
    }
}

fn read_exact(stream: &mut TcpStream, buf: &mut [u8]) -> std::io::Result<()> {
    let mut got = 0;
    while got < buf.len() {
        let n = stream.read(&mut buf[got..])?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "клиент закрыл соединение",
            ));
        }
        got += n;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doh::DohClient;
    use crate::netutil;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener as StdTcpListener;
    use std::sync::Mutex;
    use std::time::Instant;

    /// Порт 5300 общий — тесты выполняются строго по одному.
    static PORT_LOCK: Mutex<()> = Mutex::new(());

    fn port_lock() -> std::sync::MutexGuard<'static, ()> {
        PORT_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn fixture_client() -> (Arc<DohClient>, std::thread::JoinHandle<()>) {
        let listener = StdTcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            listener.set_nonblocking(true).ok();
            let deadline = Instant::now() + Duration::from_secs(15);
            let mut served = 0usize;
            let mut idle_since = Instant::now();
            while Instant::now() < deadline {
                let (mut stream, _) = match listener.accept() {
                    Ok(x) => x,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if served >= 2 && idle_since.elapsed() > Duration::from_millis(500) {
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(50));
                        continue;
                    }
                    Err(_) => return,
                };
                served += 1;
                idle_since = Instant::now();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        return;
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
                let _ = reader.read_exact(&mut body);
                let mut resp = body.clone();
                resp[2] = 0x81;
                resp[3] = 0x80;
                resp[6] = 0;
                resp[7] = 1;
                resp.extend_from_slice(&[
                    0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 7, 7, 7, 7,
                ]);
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&resp);
            }
        });
        let client = Arc::new(DohClient::with_endpoints(vec![format!(
            "http://{}/dns-query",
            addr
        )]));
        (client, handle)
    }

    #[test]
    fn udp_and_tcp_resolution() {
        let _lock = port_lock();
        let (client, handle) = fixture_client();
        let server = DnsServer::start(client.clone()).expect("старт резолвера");
        // UDP: с повторами — первая попытка на медленном CI может истечь.
        let mut udp_result = None;
        let mut last_err = String::new();
        for _ in 0..4 {
            match netutil::query_local_dns("udp.test", LISTEN_PORT) {
                Ok(v) => {
                    udp_result = Some(v);
                    break;
                }
                Err(e) => {
                    last_err = e;
                    std::thread::sleep(Duration::from_millis(250));
                }
            }
        }
        let ips = udp_result.unwrap_or_else(|| panic!("UDP-ответ: {}", last_err));
        assert_eq!(ips, vec!["7.7.7.7"]);
        // TCP (формат с длиной в первых двух байтах)
        let query = netutil::dns_query("tcp.test", 0x4444);
        let mut stream = TcpStream::connect(("127.0.0.1", LISTEN_PORT)).expect("TCP-коннект");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let len = query.len() as u16;
        stream.write_all(&[(len >> 8) as u8, (len & 0xFF) as u8]).unwrap();
        stream.write_all(&query).unwrap();
        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).unwrap();
        let rlen = ((len_buf[0] as usize) << 8) | len_buf[1] as usize;
        let mut answer = vec![0u8; rlen];
        stream.read_exact(&mut answer).unwrap();
        assert_eq!(answer[3] & 0x0F, 0);
        assert!(answer.len() > 12);

        server.stop();
        assert!(DnsServer::wait_stopped(8000), "порт 5300 не освободился");
        let _ = handle.join();
    }

    #[test]
    fn restart_after_stop() {
        let _lock = port_lock();
        let (client, _handle) = fixture_client();
        let first = DnsServer::start(client.clone()).unwrap();
        first.stop();
        assert!(DnsServer::wait_stopped(8000));
        let second = DnsServer::start(client).expect("перезапуск");
        second.stop();
        assert!(DnsServer::wait_stopped(8000));
    }

    #[test]
    fn stop_without_start_is_safe() {
        let _lock = port_lock();
        // wait_stopped на свободном порте
        assert!(DnsServer::wait_stopped(500));
        let _ = Instant::now();
    }
}
