use std::env;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const HANDSHAKE: Duration = Duration::from_secs(5);
const IDLE: Duration = Duration::from_secs(90);
const HEADER_LIMIT: usize = 8192;
const SESSION_LIMIT: usize = 32;

fn read_header(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let deadline = Instant::now() + HANDSHAKE;
    let mut header = Vec::new();
    while header.len() < HEADER_LIMIT {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        stream.set_read_timeout(Some(remaining))?;
        let mut byte = [0];
        stream.read_exact(&mut byte)?;
        header.push(byte[0]);
        if header.ends_with(b"\r\n\r\n") {
            return Ok(header);
        }
    }
    Err(io::Error::new(io::ErrorKind::InvalidData, "header too large"))
}

fn destination(header: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(header).ok()?;
    let mut lines = text.split("\r\n");
    let mut request = lines.next()?.split(' ');
    if request.next()? != "CONNECT" {
        return None;
    }
    let authority = request.next()?;
    if !matches!(request.next()?, "HTTP/1.1" | "HTTP/1.0") || request.next().is_some() {
        return None;
    }
    let host = authority.strip_suffix(":443")?;
    if host.len() > 253 || !host.split('.').all(|label| {
        !label.is_empty() && label.len() <= 63 && !label.starts_with('-')
            && !label.ends_with('-') && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        return None;
    }
    // No general-purpose forwarding to arbitrary or private destinations.
    let host = host.to_ascii_lowercase();
    let allowed = ["youtube.com", "youtu.be", "googlevideo.com", "ytimg.com",
        "youtube-nocookie.com", "youtubei.googleapis.com", "yt3.ggpht.com"];
    allowed.iter().any(|&domain| host == domain || host.strip_suffix(domain).is_some_and(|prefix| prefix.ends_with('.')))
        .then_some(authority)
}

fn reply(stream: &mut TcpStream, status: &str) -> io::Result<()> {
    write!(stream, "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
}

fn relay(mut source: TcpStream, mut target: TcpStream) -> io::Result<()> {
    let result = io::copy(&mut source, &mut target).map(|_| ());
    if result.is_err() {
        let _ = source.shutdown(Shutdown::Both);
        let _ = target.shutdown(Shutdown::Both);
    } else {
        let _ = target.shutdown(Shutdown::Write);
    }
    result
}

fn session(mut client: TcpStream, upstream: SocketAddr) -> io::Result<()> {
    client.set_write_timeout(Some(HANDSHAKE))?;
    let header = match read_header(&mut client) {
        Ok(header) => header,
        Err(_) => return reply(&mut client, "400 Bad Request"),
    };
    let Some(authority) = destination(&header) else {
        return reply(&mut client, "403 Forbidden");
    };
    let connect = || -> io::Result<TcpStream> {
        let mut remote = TcpStream::connect_timeout(&upstream, HANDSHAKE)?;
        remote.set_write_timeout(Some(HANDSHAKE))?;
        write!(remote, "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n")?;
        let response = read_header(&mut remote)?;
        let first = response.split(|b| *b == b'\r').next().unwrap_or_default();
        let mut fields = first.split(|b| *b == b' ');
        let version = fields.next();
        if (version != Some(&b"HTTP/1.1"[..]) && version != Some(&b"HTTP/1.0"[..]))
            || fields.next() != Some(&b"200"[..]) {
            return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "upstream rejected CONNECT"));
        }
        Ok(remote)
    };
    let remote = match connect() {
        Ok(remote) => remote,
        Err(_) => return reply(&mut client, "502 Bad Gateway"),
    };
    client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    for stream in [&client, &remote] {
        stream.set_read_timeout(Some(IDLE))?;
        stream.set_write_timeout(Some(IDLE))?;
    }
    let a = client.try_clone()?;
    let b = remote.try_clone()?;
    thread::scope(|scope| {
        let reverse = scope.spawn(move || relay(remote, a));
        let forward = relay(client, b);
        let reverse = reverse.join().map_err(|_| io::Error::other("relay failed"))?;
        forward.and(reverse)
    })
}

fn parse_addr(value: &str) -> io::Result<SocketAddr> {
    value.parse::<SocketAddr>().ok().filter(|addr| addr.ip().is_loopback() && addr.port() >= 1024)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "expected a loopback address and port >= 1024"))
}

fn main() -> io::Result<()> {
    let args: Vec<String> = env::args().collect();
    if args.len() != 3 {
        eprintln!("Usage: ru-yout 127.0.0.1:2080 127.0.0.1:<upstream-port>");
        std::process::exit(2);
    }
    let listen = parse_addr(&args[1])?;
    let upstream = parse_addr(&args[2])?;
    if listen == upstream || listen.port() == upstream.port() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "listener and upstream must use different ports"));
    }
    let listener = TcpListener::bind(listen)?;
    let active = Arc::new(Mutex::new(0usize));
    eprintln!("Listening on {listen}; upstream {upstream}; YouTube access not verified");
    for client in listener.incoming() {
        let mut client = client?;
        let mut count = active.lock().unwrap();
        if *count >= SESSION_LIMIT {
            drop(count);
            let _ = client.set_nonblocking(true);
            let _ = reply(&mut client, "503 Service Unavailable");
            continue;
        }
        *count += 1;
        drop(count);
        let sessions = Arc::clone(&active);
        if thread::Builder::new().spawn(move || {
            let _ = session(client, upstream);
            *sessions.lock().unwrap() -= 1;
        }).is_err() {
            *active.lock().unwrap() -= 1;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_youtube_https_authorities() {
        for host in ["www.youtube.com", "rr1.googlevideo.com", "YTIMG.COM"] {
            let request = format!("CONNECT {host}:443 HTTP/1.1\r\n\r\n");
            assert!(destination(request.as_bytes()).is_some());
        }
        for authority in ["youtube.com.evil.test:443", "notyoutube.com:443", "127.0.0.1:443",
            "youtube.com:80", "user@youtube.com:443", "youtube.com:0443"] {
            let request = format!("CONNECT {authority} HTTP/1.1\r\n\r\n");
            assert!(destination(request.as_bytes()).is_none());
        }
    }

    #[test]
    fn rejects_non_loopback_and_privileged_ports() {
        assert!(parse_addr("127.0.0.1:2080").is_ok());
        assert!(parse_addr("[::1]:2080").is_ok());
        assert!(parse_addr("0.0.0.0:2080").is_err());
        assert!(parse_addr("127.0.0.1:53").is_err());
    }

    #[test]
    fn forwards_bytes_only_after_successful_connect() {
        let stub = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = stub.local_addr().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let worker = thread::spawn(move || session(server, address).unwrap());
        let fake = thread::spawn(move || {
            let (mut proxy, _) = stub.accept().unwrap();
            assert!(read_header(&mut proxy).unwrap().starts_with(b"CONNECT www.youtube.com:443 "));
            proxy.write_all(b"HTTP/1.1 200 OK\r\n\r\nhello").unwrap();
            let mut input = [0; 4];
            proxy.read_exact(&mut input).unwrap();
            assert_eq!(&input, b"test");
        });
        client.write_all(b"CONNECT www.youtube.com:443 HTTP/1.1\r\n\r\ntest").unwrap();
        assert!(read_header(&mut client).unwrap().starts_with(b"HTTP/1.1 200 "));
        let mut data = [0; 5];
        client.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"hello");
        client.shutdown(Shutdown::Write).unwrap();
        fake.join().unwrap();
        worker.join().unwrap();
    }
}
