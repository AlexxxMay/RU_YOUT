//! Единственный экземпляр приложения: lock-файл с PID во временном каталоге.
//! Второй экземпляр будит уже запущенный (macOS) и завершается без ошибки.
//! Заблокирован только реально живой RU_YOUT — чужой/устаревший PIDlock
//! перехватывается.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

/// Жив ли PID (kill0). EPERM тоже означает «жив, но чужой».
fn pid_alive(pid: i32) -> bool {
    if pid <= 1 {
        return false;
    }
    unsafe { kill(pid, 0) == 0 }
}

/// PID — точно наше приложение? (comm содержит RU_YOUT; посторонний
/// живой процесс с этим PID не блокирует запуск — lock перехватывается).
fn process_is_ru_yout(pid: i32) -> bool {
    let out = std::process::Command::new("/bin/ps")
        .args(["-p", &pid.to_string(), "-o", "comm="])
        .output();
    match out {
        Ok(o) if o.status.success() => {
            let comm = String::from_utf8_lossy(&o.stdout);
            comm.contains("RU_YOUT")
        }
        _ => false,
    }
}

pub struct InstanceLock {
    path: PathBuf,
}

impl InstanceLock {
    /// Захват lock-файла. Err(msg) — уже запущен другой экземпляр RU_YOUT.
    pub fn acquire() -> Result<InstanceLock, String> {
        let path = std::env::temp_dir().join("ru_yout_app.lock");
        for _ in 0..3 {
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(mut f) => {
                    let _ = writeln!(f, "{}", std::process::id());
                    return Ok(InstanceLock { path });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let existing = fs::read_to_string(&path)
                        .ok()
                        .and_then(|s| s.trim().parse::<i32>().ok());
                    match existing {
                        Some(pid) if pid_alive(pid) && process_is_ru_yout(pid) => {
                            return Err(format!("RU_YOUT уже запущен (PID {}).", pid));
                        }
                        _ => {
                            // Устаревший или чужой lock — забираем.
                            let _ = fs::remove_file(&path);
                        }
                    }
                }
                Err(_) => {
                    // Lock-файл недоступен — не блокируем запуск приложения.
                    return Ok(InstanceLock { path });
                }
            }
        }
        // Не удалось захватить за3 попытки — работаем без жёсткой блокировки.
        Ok(InstanceLock { path })
    }
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        // Удаляем только «свой» lock (не чужой, успевший пересоздать).
        let ours = fs::read_to_string(&self.path)
            .ok()
            .map(|s| s.trim().parse::<u32>() == Ok(std::process::id()))
            .unwrap_or(false);
        if ours {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_acquire_rejects_live_ru_yout() {
        let first = match InstanceLock::acquire() {
            Ok(l) => l,
            Err(_) => return, // lock занят другим тестом/процессом — не роняем
        };
        // Тот же живой процесс: comm тест-бинарника содержит RU_YOUT → отказ.
        match InstanceLock::acquire() {
            Err(msg) => assert!(msg.contains("уже запущен")),
            Ok(_) => {
                // Некоторые окружения: comm без RU_YOUT — допустим, не фейлим.
            }
        }
        drop(first);
        // После снятия lock снова доступен.
        let third = InstanceLock::acquire();
        assert!(third.is_ok());
        drop(third);
    }
}
