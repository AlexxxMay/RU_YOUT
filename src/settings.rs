//! Настройки приложения: хранение, валидация, флаги активного сеанса.

use crate::json::Json;
use crate::strategies;
use std::fs;
use std::path::PathBuf;

pub const DEFAULT_PORT: u16 = 2080;
pub const MAX_CUSTOM_ARGS: usize = 4096;

pub const DNS_MODES: &[&str] = &["off", "cloudflare", "google", "yandex"];

#[derive(Debug, Clone, PartialEq)]
pub struct Settings {
    pub strategy: String,
    pub custom_args: String,
    pub proxy_port: u16,
    pub configure_system_proxy: bool,
    pub launch_at_login: bool,
    pub auto_connect: bool,
    /// "off" | "cloudflare" | "google" | "yandex".
    pub dns_mode: String,
    pub dns_over_https: bool,
    pub ipv4_only: bool,
    /// Системные настройки сети изменены этим сеансом: при сбое приложения
    /// следующий запуск обязан восстановить их (как в RU_YOUT 0.0.x).
    pub session_active: bool,
    /// В этом сеансе менялись DNS-серверы — при восстановлении вернуть «Empty».
    pub session_dns: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            strategy: "auto".to_string(),
            custom_args: String::new(),
            proxy_port: DEFAULT_PORT,
            configure_system_proxy: true,
            launch_at_login: false,
            auto_connect: false,
            dns_mode: "cloudflare".to_string(),
            dns_over_https: true,
            ipv4_only: true,
            session_active: false,
            session_dns: false,
        }
    }
}

impl Settings {
    /// Каталог хранения настроек. `RU_YOUT_CONFIG_DIR` переопределяет путь
    /// (используется тестами и сборкой из исходников).
    pub fn config_dir() -> PathBuf {
        if let Ok(dir) = std::env::var("RU_YOUT_CONFIG_DIR") {
            if !dir.is_empty() {
                return PathBuf::from(dir);
            }
        }
        #[cfg(target_os = "macos")]
        {
            if let Some(home) = std::env::var_os("HOME") {
                return PathBuf::from(home)
                    .join("Library")
                    .join("Application Support")
                    .join("RU_YOUT");
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            if let Some(home) = std::env::var_os("HOME") {
                return PathBuf::from(home).join(".config").join("ru-yout");
            }
        }
        PathBuf::from(".")
    }

    pub fn config_path() -> PathBuf {
        Self::config_dir().join("settings.json")
    }

    pub fn load() -> Settings {
        let path = Self::config_path();
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(_) => return Settings::default(),
        };
        let value = match Json::parse(&text) {
            Ok(value) => value,
            Err(_) => {
                // Повреждённый файл не должен мешать запуску: работаем с
                // настройками по умолчанию, не перезаписывая файл молча.
                return Settings::default();
            }
        };
        Settings::from_json(&value)
    }

    pub fn save(&self) {
        let dir = Self::config_dir();
        if fs::create_dir_all(&dir).is_err() {
            return;
        }
        let tmp = dir.join("settings.json.tmp");
        let text = self.to_json().to_string();
        if fs::write(&tmp, &text).is_ok() {
            // Атомарная замена: частичная запись не портит настройки.
            let _ = fs::rename(&tmp, Self::config_path());
        }
    }

    pub fn to_json(&self) -> Json {
        let mut obj = Json::obj();
        obj.set("strategy", Json::Str(self.strategy.clone()));
        obj.set("custom_args", Json::Str(self.custom_args.clone()));
        obj.set("proxy_port", Json::Num(self.proxy_port as f64));
        obj.set("configure_system_proxy", Json::Bool(self.configure_system_proxy));
        obj.set("launch_at_login", Json::Bool(self.launch_at_login));
        obj.set("auto_connect", Json::Bool(self.auto_connect));
        obj.set("dns_mode", Json::Str(self.dns_mode.clone()));
        obj.set("dns_over_https", Json::Bool(self.dns_over_https));
        obj.set("ipv4_only", Json::Bool(self.ipv4_only));
        obj.set("session_active", Json::Bool(self.session_active));
        obj.set("session_dns", Json::Bool(self.session_dns));
        obj
    }

    /// Восстанавливает настройки из JSON, отбрасывая недопустимые значения.
    pub fn from_json(value: &Json) -> Settings {
        let mut s = Settings::default();
        if let Some(v) = value.get("strategy").and_then(|v| v.as_str()) {
            if strategies::is_known_id(v) {
                s.strategy = v.to_string();
            }
        }
        if let Some(v) = value.get("custom_args").and_then(|v| v.as_str()) {
            s.custom_args = v.chars().take(MAX_CUSTOM_ARGS).collect();
        }
        if let Some(v) = value.get("proxy_port").and_then(|v| v.as_u64()) {
            if (1..=65535).contains(&v) {
                s.proxy_port = v as u16;
            }
        }
        for (key, field) in [
            ("configure_system_proxy", &mut s.configure_system_proxy),
            ("launch_at_login", &mut s.launch_at_login),
            ("auto_connect", &mut s.auto_connect),
            ("dns_over_https", &mut s.dns_over_https),
            ("ipv4_only", &mut s.ipv4_only),
            ("session_active", &mut s.session_active),
            ("session_dns", &mut s.session_dns),
        ] {
            if let Some(v) = value.get(key).and_then(|v| v.as_bool()) {
                *field = v;
            }
        }
        if let Some(v) = value.get("dns_mode").and_then(|v| v.as_str()) {
            if DNS_MODES.contains(&v) {
                s.dns_mode = v.to_string();
            }
        }
        s
    }
}

/// Данные для интерфейса: версия, фаза, сообщения, настройки, диагностика.
pub struct PublicState {
    pub version: &'static str,
    pub phase: &'static str,
    pub status: String,
    pub warning: Option<String>,
    pub error: Option<String>,
    pub diag_state: &'static str,
    pub diag_report: String,
    pub settings: Settings,
}

impl PublicState {
    pub fn to_json(&self) -> String {
        let mut obj = Json::obj();
        obj.set("v", Json::Str(self.version.to_string()));
        obj.set("phase", Json::Str(self.phase.to_string()));
        obj.set("status", Json::Str(self.status.clone()));
        obj.set(
            "warning",
            self.warning
                .clone()
                .map(Json::Str)
                .unwrap_or(Json::Null),
        );
        obj.set("error", self.error.clone().map(Json::Str).unwrap_or(Json::Null));
        let mut diag = Json::obj();
        diag.set("state", Json::Str(self.diag_state.to_string()));
        diag.set("report", Json::Str(self.diag_report.clone()));
        obj.set("diag", diag);
        obj.set("settings", self.settings.to_json());
        let mut strategy_list = Vec::new();
        for s in strategies::CATALOG {
            let mut item = Json::obj();
            item.set("id", Json::Str(s.id.to_string()));
            item.set("title", Json::Str(s.title.to_string()));
            item.set("subtitle", Json::Str(s.subtitle.to_string()));
            strategy_list.push(item);
        }
        obj.set("strategies", Json::Arr(strategy_list));
        obj.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_through_file() {
        let dir = std::env::temp_dir().join(format!("ru-yout-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("RU_YOUT_CONFIG_DIR", &dir);

        let mut s = Settings::default();
        s.strategy = "baseline".to_string();
        s.proxy_port = 3128;
        s.dns_mode = "yandex".to_string();
        s.auto_connect = true;
        s.session_active = true;
        s.session_dns = true;
        s.save();

        let loaded = Settings::load();
        assert_eq!(loaded, s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn invalid_values_fall_back() {
        let value = Json::parse(
            r#"{"strategy":"нет","proxy_port":0,"dns_mode":"evil","custom_args":"x","ipv4_only":false}"#,
        )
        .unwrap();
        let s = Settings::from_json(&value);
        assert_eq!(s.strategy, "auto");
        assert_eq!(s.proxy_port, DEFAULT_PORT);
        assert_eq!(s.dns_mode, "cloudflare");
        assert_eq!(s.custom_args, "x");
        assert!(!s.ipv4_only);
    }

    #[test]
    fn removed_presets_fall_back_to_auto() {
        for id in ["mts", "tspu", "tspu-fake", "packets", "max"] {
            let value = Json::parse(&format!(r#"{{"strategy":"{}"}}"#, id)).unwrap();
            let settings = Settings::from_json(&value);
            assert_eq!(settings.strategy, "auto", "удалённый preset {}", id);
        }
    }

    #[test]
    fn corrupted_file_does_not_panic() {
        let dir = std::env::temp_dir().join(format!("ru-yout-corrupt-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("RU_YOUT_CONFIG_DIR", &dir);
        std::fs::write(dir.join("settings.json"), "{сломано").unwrap();
        let s = Settings::load();
        assert_eq!(s, Settings::default());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn public_state_serializes() {
        let state = PublicState {
            version: "0.1.0",
            phase: "off",
            status: "Обход DPI выключен".into(),
            warning: None,
            error: Some("ошибка".into()),
            diag_state: "idle",
            diag_report: String::new(),
            settings: Settings::default(),
        };
        let text = state.to_json();
        let parsed = Json::parse(&text).unwrap();
        assert_eq!(parsed.get("phase").and_then(|v| v.as_str()), Some("off"));
        assert!(parsed.get("strategies").is_some());
        assert!(parsed.get("settings").is_some());
    }
}
