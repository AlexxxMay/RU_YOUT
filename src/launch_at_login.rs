//! Автозапуск приложения при входе в macOS (через LaunchAgent пользователя).

use std::fs;
use std::path::PathBuf;
use std::process::Command;

pub const LABEL: &str = "com.ru-yout.autostart";

pub fn plist_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    if home.is_empty() {
        return None;
    }
    Some(
        PathBuf::from(home)
            .join("Library")
            .join("LaunchAgents")
            .join(format!("{}.plist", LABEL)),
    )
}

/// Путь к приложению .app для LaunchAgent (из текущего бинарника).
pub fn app_bundle_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    for ancestor in exe.ancestors() {
        if ancestor
            .extension()
            .map(|e| e == "app")
            .unwrap_or(false)
        {
            return Some(ancestor.to_path_buf());
        }
    }
    None
}

/// Включает/выключает автозапуск. Возвращает успех операции.
pub fn set_enabled(enabled: bool) -> bool {
    let path = match plist_path() {
        Some(p) => p,
        None => return false,
    };
    if enabled {
        let app_path = match app_bundle_path() {
            Some(p) => p,
            None => return false, // запуск из исходников: автозапуск недоступен
        };
        let plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{label}</string>
	<key>ProgramArguments</key>
	<array>
		<string>/usr/bin/open</string>
		<string>{app}</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>ProcessType</key>
	<string>Interactive</string>
</dict>
</plist>
"#,
            label = LABEL,
            app = xml_escape(&app_path.to_string_lossy()),
        );
        let dir = match path.parent() {
            Some(d) => d,
            None => return false,
        };
        if fs::create_dir_all(dir).is_err() {
            return false;
        }
        // Атомарная запись
        let tmp = path.with_extension("plist.tmp");
        if fs::write(&tmp, &plist).is_err() {
            return false;
        }
        if fs::rename(&tmp, &path).is_err() {
            let _ = fs::remove_file(&tmp);
            return false;
        }
        let _ = run_launchctl(&["unload", &path.to_string_lossy()]);
        run_launchctl(&["load", "-w", &path.to_string_lossy()])
    } else {
        let path_str = path.to_string_lossy().to_string();
        let _ = run_launchctl(&["unload", "-w", &path_str]);
        let _ = fs::remove_file(&path);
        true
    }
}

fn run_launchctl(args: &[&str]) -> bool {
    match Command::new("/bin/launchctl").args(args).output() {
        Ok(o) => o.status.success(),
        Err(_) => false,
    }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plist_content_shape() {
        // Без .app-окружения включение отклоняется, выключение не падает.
        std::env::set_var(
            "HOME",
            std::env::temp_dir().join(format!("ru-yout-home-{}", std::process::id())),
        );
        let _ = fs::create_dir_all(std::env::temp_dir().join(format!(
            "ru-yout-home-{}",
            std::process::id()
        )));
        assert!(!set_enabled(true), "без .app автозапуск не включается");
        // выключение: файла может не быть — это не ошибка
        let _ = set_enabled(false);
        if let Some(p) = plist_path() {
            assert!(!p.exists() || fs::read_to_string(&p).unwrap_or_default().contains(LABEL));
        }
    }

    #[test]
    fn app_bundle_detection() {
        // Текущий бинарник тестов не в .app → None (или .app при запуске из бандла).
        let _ = app_bundle_path();
    }

    #[test]
    fn xml_escape_quotes() {
        assert_eq!(xml_escape("a<b>&'\""), "a&lt;b&gt;&amp;&apos;&quot;");
    }
}
