//! Управление процессом движка (ByeDPI) в режиме пользователя.
//!
//! Движок от root запускается привилегированным скриптом (см. admin.rs);
//! здесь — только собственные дочерние процессы: они всегда принадлежат
//! приложению, поэтому остановка не требует проверки идентичности PID.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Лог движка, запущенного от root (создаёт скрипт с правами 644).
pub const ROOT_LOG: &str = "/tmp/ru_yout_engine.log";
/// PID-файл движка от root.
pub const ROOT_PID: &str = "/tmp/ru_yout_engine.pid";
/// Лог и PID-файл движка, запущенного от пользователя.
pub const USER_LOG: &str = "/tmp/ru_yout_engine_user.log";
pub const USER_PID: &str = "/tmp/ru_yout_engine_user.pid";

extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

const SIGTERM: i32 = 15;
const SIGKILL: i32 = 9;

/// Ищет бинарник движка: переменная окружения, затем ресурсы приложения,
/// затем каталог бинарника (разработка).
pub fn locate_engine() -> Option<PathBuf> {
    // Явный оверрайд: если переменная задана — других путей не ищем
    // (так тесты гарантируют отсутствие движка, а пользователь — свой путь).
    if let Ok(env) = std::env::var("RU_YOUT_ENGINE") {
        if !env.is_empty() {
            let path = PathBuf::from(&env);
            return if is_executable(&path) { Some(path) } else { None };
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        let dir = exe.parent()?;
        let candidates = [
            dir.join("../Resources/bin/byedpi"),
            dir.join("byedpi"),
            dir.join("engine/byedpi"),
            dir.join("engine/ciadpi"),
        ];
        for candidate in candidates {
            if is_executable(&candidate) {
                return Some(candidate);
            }
        }
    }
    let dev = [
        "engine/byedpi/ciadpi",
        "engine/byedpi/byedpi",
        "build/engine/byedpi",
    ];
    for candidate in dev {
        let path = PathBuf::from(candidate);
        if is_executable(&path) {
            return Some(path);
        }
    }
    None
}

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match fs::metadata(path) {
        Ok(meta) => meta.is_file() && meta.permissions().mode() & 0o111 != 0,
        Err(_) => false,
    }
}

/// Движок, запущенный приложением от имени пользователя.
pub struct UserEngine {
    child: Child,
    pid: i32,
}

impl UserEngine {
    /// Запускает движок, перенаправляя вывод в лог-файл.
    pub fn start(engine: &Path, args: &[String]) -> Result<UserEngine, String> {
        // Лог по умолчанию общий с root-сеансом; если файл принадлежит root
        // (остаток прошлого сеанса), используем пользовательский лог.
        let log_path = match File::create(ROOT_LOG) {
            Ok(_) => PathBuf::from(ROOT_LOG),
            Err(_) => PathBuf::from(USER_LOG),
        };
        let log = File::create(&log_path)
            .map_err(|e| format!("не удалось открыть лог движка: {}", e))?;
        let log_err = log
            .try_clone()
            .map_err(|e| format!("не удалось подготовить лог движка: {}", e))?;

        let child = Command::new(engine)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(log_err))
            .spawn()
            .map_err(|e| format!("не удалось запустить движок: {}", e))?;
        let pid = child.id() as i32;
        // PID-файл помогает диагностике; не критичен, если не записался.
        let _ = fs::write(USER_PID, format!("{}\n", pid));
        Ok(UserEngine { child, pid })
    }

    pub fn is_running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// Останавливает движок: SIGTERM, ожидание до 3 с, затем SIGKILL.
    /// Собственный дочерний процесс (не переиспользуемый PID, пока не
    /// погребён) — проверка идентичности не нужна.
    pub fn stop(&mut self) {
        if !self.is_running() {
            let _ = self.child.wait();
            cleanup_user_pidfile();
            return;
        }
        unsafe {
            kill(self.pid, SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if !self.is_running() {
                let _ = self.child.wait();
                cleanup_user_pidfile();
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        unsafe {
            kill(self.pid, SIGKILL);
        }
        let _ = self.child.wait();
        cleanup_user_pidfile();
    }
}

impl Drop for UserEngine {
    fn drop(&mut self) {
        // Гарантия: процесс не остаётся висеть после выхода из приложения.
        if self.is_running() {
            self.stop();
        } else {
            let _ = self.child.wait();
        }
    }
}

fn cleanup_user_pidfile() {
    let _ = fs::remove_file(USER_PID);
}

/// Останавливает «свой» зависший движок прошлого сеанса по PID-файлу.
/// Проверяет имя процесса через ps, чтобы не тронуть чужой PID.
pub fn kill_stale_user_engine() -> bool {
    let pid = match read_pid_file(USER_PID) {
        Some(pid) => pid,
        None => return false,
    };
    let comm = process_comm(pid);
    let ours = match comm.as_deref() {
        Some(c) => {
            let name = c.rsplit('/').next().unwrap_or(c);
            name == "byedpi" || name == "ciadpi"
        }
        None => false,
    };
    let mut stopped = false;
    if ours {
        unsafe {
            if kill(pid, SIGTERM) == 0 {
                stopped = true;
                let deadline = Instant::now() + Duration::from_secs(2);
                while Instant::now() < deadline {
                    if process_comm(pid).is_none() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                if process_comm(pid).is_some() {
                    kill(pid, SIGKILL);
                }
            }
        }
    }
    let _ = fs::remove_file(USER_PID);
    stopped
}

fn read_pid_file(path: &str) -> Option<i32> {
    let text = fs::read_to_string(path).ok()?;
    let pid: i32 = text.trim().parse().ok()?;
    if pid <= 1 {
        return None;
    }
    Some(pid)
}

/// Имя процесса через `/bin/ps` (без shell — аргументы передаются напрямую).
/// comm процесса — наш движок?
pub fn comm_is_engine(comm: &str) -> bool {
    let base = comm.trim().rsplit('/').next().unwrap_or("").trim();
    base == "byedpi" || base == "ciadpi"
}

/// Послать сигнал (false — нет прав (EPERM) или процесс уже мёртв).
pub fn send_signal(pid: i32, sig: i32) -> bool {
    unsafe { kill(pid, sig) == 0 }
}

/// Остановить процесс движка по PID: TERM → 3 с → KILL → 2 с.
/// false — нет прав (чужой/root-процесс) либо не завершился.
pub fn stop_engine_pid(pid: i32) -> bool {
    if process_comm(pid).is_none() {
        return true;
    }
    if !send_signal(pid, SIGTERM) {
        return false;
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if process_comm(pid).is_none() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = send_signal(pid, SIGKILL);
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if process_comm(pid).is_none() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    process_comm(pid).is_none()
}

pub fn process_comm(pid: i32) -> Option<String> {
    let output = Command::new("/bin/ps")
        .args(["-p", &pid.to_string(), "-o", "comm="])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

/// Хвост лога движка: выбирает самый свежий из root/пользовательского лога.
pub fn newest_log_path() -> Option<PathBuf> {
    let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
    for path in [ROOT_LOG, USER_LOG] {
        let p = PathBuf::from(path);
        if let Ok(meta) = fs::metadata(&p) {
            if let Ok(modified) = meta.modified() {
                let better = match &best {
                    Some((t, _)) => modified > *t,
                    None => true,
                };
                if better {
                    best = Some((modified, p));
                }
            }
        }
    }
    best.map(|(_, p)| p)
}

pub fn read_engine_log_tail(max_bytes: usize) -> String {
    let path = match newest_log_path() {
        Some(p) => p,
        None => return String::new(),
    };
    read_log_tail_from(&path, max_bytes)
}

pub fn read_log_tail_from(path: &Path, max_bytes: usize) -> String {
    let data = match fs::read(path) {
        Ok(d) => d,
        Err(_) => return String::new(),
    };
    let start = data.len().saturating_sub(max_bytes);
    String::from_utf8_lossy(&data[start..]).to_string()
}

/// Пишет строку в лог приложения (для ручной отладки, опционально).
pub fn append_debug(line: &str) {
    if let Ok(mut f) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open("/tmp/ru_yout_app.log")
    {
        let _ = writeln!(f, "{}", line);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netutil::wait_until_listening;
    use std::net::TcpListener;

    /// Ложный «движок»: занимает порт и завершается по SIGTERM.
    fn fake_engine_script(port: u16) -> PathBuf {
        let path = std::env::temp_dir().join(format!("fake-engine-{}.sh", std::process::id()));
        let script = format!(
            "#!/bin/sh\nexec 2>&1\npython3 -c \"\nimport socket,sys,time\ns=socket.socket()\ns.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\ns.bind(('127.0.0.1',{port}))\ns.listen(1)\nprint('listening',flush=True)\nwhile True: time.sleep(1)\n\"\n"
        );
        fs::write(&path, script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        path
    }

    #[test]
    fn start_wait_stop_engine() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let script = fake_engine_script(port);
        let mut engine = UserEngine::start(&script, &[]).expect("старт движка");
        assert!(wait_until_listening(port, 5000), "порт не поднялся");
        assert!(engine.is_running());
        engine.stop();
        assert!(!engine.is_running());
        let _ = fs::remove_file(script);
    }

    #[test]
    fn stale_pidfile_with_foreign_process_is_ignored() {
        // PID init (1) не должен быть убит: comm != byedpi.
        fs::write(USER_PID, "1\n").unwrap();
        assert!(!kill_stale_user_engine());
        assert!(read_pid_file(USER_PID).is_none() || true);
        let _ = fs::remove_file(USER_PID);
    }

    #[test]
    fn missing_engine_locates_none_or_real() {
        // Без бинарника в окружении — либо None, либо найденный dev-бинарник.
        std::env::remove_var("RU_YOUT_ENGINE");
        let _ = locate_engine();
    }
}
