//! Состояние приложения: настройки + управление движком, DNS и сетью.
//!
//! Правила, унаследованные из RU_YOUT 0.0.x (исправленные фундаментальные
//! ошибки прошлых релизов):
//!   * порядок включения: восстановление → остановка старого движка →
//!     DNS-резолвер (5300) → движок → системный прокси (0.0.10/0.0.15);
//!   * отмена запроса прав администратора или сбой восстановления не
//!     сбрасывают признак активного сеанса — приложение предлагает
//!     повторить отключение (0.0.16);
//!   * при выключении сначала восстанавливается сеть, затем останавливается
//!     движок: браузер не остаётся с мёртвым прокси (0.0.x);
//!   * при выходе приложение ждёт завершения своего движка (0.0.16);
//!   * занятый порт диагностируется заранее с понятным сообщением (0.0.15);
//!   * флаги сеанса пишутся ДО привилегированного шага и чистятся при
//!     отмене — сбой посреди script не оставляет систему без восстановления.
//!
//! Новое в 0.1 (правило «Безопасность»): движок получает права root
//! только когда это необходимо — fake-пакеты (raw-сокет) или DNS-релей
//! на порту 53 при включённом DoH. В остальных случаях движок работает
//! от имени пользователя.

use crate::admin::{self, EnableOptions};
use crate::diagnostics;
use crate::dns_server::DnsServer;
use crate::doh::DohClient;
use crate::engine::{self, UserEngine};
use crate::netutil;
use crate::settings::{PublicState, Settings};
use crate::strategies;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

pub const VERSION: &str = match option_env!("RU_YOUT_VERSION") {
    Some(v) => v,
    None => env!("CARGO_PKG_VERSION"),
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Off,
    Starting,
    On,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Off => "off",
            Phase::Starting => "starting",
            Phase::On => "on",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum DiagState {
    Idle,
    Running,
    Done(String),
}

impl DiagState {
    pub fn as_str(&self) -> &'static str {
        match self {
            DiagState::Idle => "idle",
            DiagState::Running => "running",
            DiagState::Done(_) => "done",
        }
    }
}

pub struct Inner {
    pub settings: Settings,
    pub phase: Phase,
    pub status: String,
    pub warning: Option<String>,
    pub error: Option<String>,
    pub diag: DiagState,
    pub engine: Option<UserEngine>,
    pub root_active: bool,
    pub dns: Option<DnsServer>,
    /// Поколение сеанса: мониторинг прошлого поколения завершается.
    pub generation: u64,
    /// Выбор стратегии во время запуска ожидает завершения текущего сеанса.
    pub restart_pending: bool,
    /// Предыдущий restart не удался; повторный выбор того же пресета
    /// должен снова попытаться применить его к сохранённому сеансу.
    pub restart_retry: bool,
}

/// Приёмник обновлений состояния (мост к WKWebView или пустой в тестах).
pub trait Ui: Send + Sync + 'static {
    fn push(&self, state_json: String);
}

#[cfg(test)]
pub struct NullUi;

#[cfg(test)]
impl Ui for NullUi {
    fn push(&self, _state_json: String) {}
}

pub struct App {
    inner: Mutex<Inner>,
    ui: Arc<dyn Ui>,
    /// Первый «ready» из UI — восстановление сеанса стартует только после
    /// загрузки интерфейса (macOS-фронтенд).
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    ready_started: AtomicBool,
}

impl App {
    pub fn new(ui: Arc<dyn Ui>) -> Arc<App> {
        let settings = Settings::load();
        Arc::new(App {
            inner: Mutex::new(Inner {
                settings,
                phase: Phase::Off,
                status: "Обход DPI выключен".to_string(),
                warning: None,
                error: None,
                diag: DiagState::Idle,
                engine: None,
                root_active: false,
                dns: None,
                generation: 0,
                restart_pending: false,
                restart_retry: false,
            }),
            ui,
            ready_started: AtomicBool::new(false),
        })
    }

    pub fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    // ------------------------------------------------------------------
    // Публикация состояния
    // ------------------------------------------------------------------

    pub fn public_state(&self) -> PublicState {
        let inner = self.lock();
        PublicState {
            version: VERSION,
            phase: inner.phase.as_str(),
            status: inner.status.clone(),
            warning: inner.warning.clone(),
            error: inner.error.clone(),
            diag_state: inner.diag.as_str(),
            diag_report: match &inner.diag {
                DiagState::Done(text) => text.clone(),
                _ => String::new(),
            },
            settings: inner.settings.clone(),
        }
    }

    pub fn push_state(&self) {
        let json = self.public_state().to_json();
        self.ui.push(json);
    }

    fn set_status(&self, status: &str) {
        self.lock().status = status.to_string();
        self.push_state();
    }

    // ------------------------------------------------------------------
    // Готовность интерфейса: восстановление после сбоя + автоподключение
    // ------------------------------------------------------------------

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub fn on_ui_ready(self: &Arc<Self>) {
        if self.ready_started.swap(true, Ordering::SeqCst) {
            return;
        }
        let app = self.clone();
        thread::Builder::new()
            .name("ru-yout-recovery".into())
            .spawn(move || app.recovery_worker())
            .ok();
    }

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    fn recovery_worker(self: &Arc<Self>) {
        let (was_active, auto_connect) = {
            let inner = self.lock();
            (inner.settings.session_active, inner.settings.auto_connect)
        };
        if was_active {
            self.set_status("Восстановление сети после прошлого сеанса…");
            if let Err(e) = self.restore_network() {
                let mut inner = self.lock();
                inner.status = "Обход DPI выключен".to_string();
                inner.warning = Some(format!(
                    "Сетевые настройки не были сброшены после прошлого сеанса: {} Перезапустите приложение и подтвердите системный запрос.",
                    e
                ));
                drop(inner);
                self.push_state();
                return; // автоподключение не запускаем, пока не восстановлено
            }
        }
        // Свой зависший движок прошлого сеанса (пользовательский).
        engine::kill_stale_user_engine();

        if auto_connect {
            self.start();
        }
    }

    // ------------------------------------------------------------------
    // Включение
    // ------------------------------------------------------------------

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub fn toggle(self: &Arc<Self>) {
        let phase = self.lock().phase;
        match phase {
            Phase::Off => self.start(),
            Phase::On => self.stop_async(),
            Phase::Starting => {}
        }
    }

    pub fn start(self: &Arc<Self>) {
        {
            let mut inner = self.lock();
            if inner.phase != Phase::Off {
                return;
            }
            inner.phase = Phase::Starting;
            inner.status = "Запуск движка…".to_string();
            inner.warning = None;
            inner.error = None;
            inner.restart_retry = false;
        }
        self.push_state();
        let app = self.clone();
        thread::Builder::new()
            .name("ru-yout-start".into())
            .spawn(move || app.start_worker())
            .ok();
    }

    fn fail_start(self: &Arc<Self>, message: String) {
        // Аварийная уборка: движок и DNS не должны остаться висеть.
        self.stop_user_engine();
        self.stop_dns();
        {
            let mut inner = self.lock();
            inner.phase = Phase::Off;
            inner.status = "Обход DPI выключен".to_string();
            inner.error = Some(message);
            inner.root_active = false;
            inner.restart_pending = false;
            inner.restart_retry = false;
        }
        self.push_state();
    }

    fn stop_user_engine(&self) {
        if let Some(mut engine) = self.lock().engine.take() {
            engine.stop();
        }
    }

    fn stop_dns(&self) {
        if let Some(dns) = self.lock().dns.take() {
            dns.stop();
        }
    }

    fn start_worker(self: &Arc<Self>) {
        let (settings, restore_required) = {
            let inner = self.lock();
            (
                inner.settings.clone(),
                inner.settings.session_active || inner.root_active,
            )
        };

        // 0. Незавершённый прошлый сеанс: восстановить сеть до всего.
        if restore_required {
            self.set_status("Восстановление сети после прошлого сеанса…");
            if let Err(e) = self.restore_network() {
                return self.fail_start(format!(
                    "Прошлый сеанс не завершён: {} Повторите отключение.",
                    e
                ));
            }
        }
        engine::kill_stale_user_engine();

        // 1. Движок.
        let engine_path = match engine::locate_engine() {
            Some(path) => path,
            None => {
                return self.fail_start("Движок обхода DPI не найден внутри приложения".into())
            }
        };

        // 2. Аргументы и решение о правах.
        let args = strategies::engine_args(
            settings.proxy_port,
            settings.ipv4_only,
            &settings.strategy,
            &settings.custom_args,
        );
        let uses_fake = strategies::uses_fake(&args);
        let root_launch = admin::needs_root(&settings, &args) && settings.configure_system_proxy;
        // fake без администратора молча не работает (raw-сокет) — скажем
        // прямо, вместо тихой деградации (правило «Надёжность»).
        let startup_warning = if uses_fake && !settings.configure_system_proxy {
            Some(
                "Стратегия с fake-пакетами требует прав администратора: включите \
                 «Настраивать системный прокси», иначе fake-сегменты пропускаются."
                    .to_string(),
            )
        } else {
            None
        };

        // 3. Порт должен быть свободен. Если его держит наш движок
        //    (осиротевший root-движок прошлых сеансов) — останавливаем:
        //    сначала своим сигналом, при нехватке прав — админ-скриптом.
        if !netutil::port_is_free(settings.proxy_port) {
            if let Err(e) = self.free_engine_port(settings.proxy_port) {
                return self.fail_start(e);
            }
        }

        // 4. DNS-резолвер ДО запуска движка: движок и релей на 53
        //    пересылают запросы на 5300 (порядок из 0.0.15).
        let use_doh =
            settings.dns_over_https && !admin::dns_servers(&settings.dns_mode).is_empty();
        if use_doh {
            self.set_status("Запуск DNS-резолвера…");
            let client = Arc::new(DohClient::new(&settings.dns_mode));
            match DnsServer::start(client) {
                Ok(dns) => self.lock().dns = Some(dns),
                Err(e) => return self.fail_start(e),
            }
        }

        // 5a. Движок от пользователя, если root не требуется.
        if !root_launch {
            self.set_status("Запуск движка…");
            match UserEngine::start(&engine_path, &args) {
                Ok(engine) => self.lock().engine = Some(engine),
                Err(e) => {
                    engine::append_debug(&format!("start: {}", e));
                    return self.fail_start(e);
                }
            }
            if !netutil::wait_until_listening(settings.proxy_port, 6000) {
                let hint = engine_bind_hint();
                return self.fail_start(format!(
                    "Движок не открыл порт 127.0.0.1:{}. {}",
                    settings.proxy_port, hint
                ));
            }
        }

        // 5b. Системный прокси / DNS / resolver (одним запросом пароля).
        if settings.configure_system_proxy {
            self.set_status("Настройка сети (прокси, DNS, движок)…");
            let services = admin::list_network_services();
            if services.is_empty() {
                return self.fail_start("Не найдены сетевые службы macOS.".into());
            }
            let dns_list: Vec<String> = admin::dns_servers(&settings.dns_mode)
                .iter()
                .map(|s| s.to_string())
                .collect();
            let opts = EnableOptions {
                port: settings.proxy_port,
                services,
                dns: dns_list.clone(),
                doh: use_doh,
                root_engine: if root_launch {
                    Some(admin::root_engine_launch(&settings))
                } else {
                    None
                },
                // Порт уже занят нашим пользовательским движком — проверка
                // внутри скрипта дала бы ложное срабатывание.
                check_port_free: root_launch,
            };

            // Флаги сеанса — ДО привилегированного шага: сбой посреди
            // скрипта не оставит систему без восстановления при следующем
            // запуске (отмену чистим сразу).
            {
                let mut inner = self.lock();
                inner.settings.session_active = true;
                inner.settings.session_dns = !dns_list.is_empty();
                inner.settings.save();
            }

            let script = admin::build_enable_script(&opts);
            match admin::run_admin(&script) {
                Ok(output) => {
                    if let Err(failure) = admin::parse_enable_output(&output) {
                        let port = settings.proxy_port;
                        match failure {
                            // Движок пережил остановку: флаги сеанса НЕ
                            // сбрасываем — иначе следующее включение не
                            // запустит восстановление и порт будет занят
                            // вечно (0.1.1).
                            admin::EnableFailure::StopFailed => {
                                engine::append_debug(&format!("enable: {}", failure.message(port)));
                                return self.fail_start(failure.message(port));
                            }
                            admin::EnableFailure::PortBusy => {
                                let owner = netutil::port_owner(port);
                                let ours = owner
                                    .as_deref()
                                    .map(netutil::owner_looks_like_engine)
                                    .unwrap_or(false);
                                if ours {
                                    // Наш осиротевший движок — флаги держим,
                                    // повторное включение остановит его.
                                    engine::append_debug(&format!(
                                        "enable: порт {} занят нашим движком ({})",
                                        port,
                                        owner.clone().unwrap_or_default()
                                    ));
                                    return self.fail_start(match &owner {
                                        Some(o) => format!(
                                            "{} Владелец: {}. Повторите включение — приложение остановит его.",
                                            failure.message(port),
                                            o
                                        ),
                                        None => failure.message(port),
                                    });
                                }
                                // Чужой процесс — честный откат флагов.
                                self.abort_enable(root_launch);
                                return self.fail_start(match &owner {
                                    Some(o) => format!("{} Владелец: {}.", failure.message(port), o),
                                    None => failure.message(port),
                                });
                            }
                            admin::EnableFailure::EngineFailed
                            | admin::EnableFailure::NoReady => {
                                self.abort_enable(root_launch);
                                return self.fail_start(failure.message(port));
                            }
                        }
                    }
                }
                Err(admin::AdminError::Cancelled) => {
                    // Отмена: скрипт не выполнялся — флаги возвращаем вспять.
                    self.abort_enable(root_launch);
                    return self.fail_start("Запрос прав администратора отменён.".into());
                }
                Err(admin::AdminError::Failed(text)) => {
                    engine::append_debug(&format!("enable: {}", text));
                    // Скрипт мог применить часть настроек — восстанавливаем.
                    let restore = admin::dns_phase_applied();
                    self.abort_enable(root_launch);
                    if let Err(e) = self.restore_network_with(restore) {
                        return self.fail_start(format!(
                            "{} Восстановление сети не удалось: {}",
                            text, e
                        ));
                    }
                    return self.fail_start(text);
                }
            }
            if root_launch {
                self.lock().root_active = true;
            }
            // Дожидаемся порта после READY (0.0.15: открытый порт изнутри
            // скрипта не считаем подтверждением — проверяем снаружи).
            if root_launch && !netutil::wait_until_listening(settings.proxy_port, 10_000) {
                let hint = engine_bind_hint();
                let _ = self.restore_network_with(true);
                return self.fail_start(format!(
                    "Движок не открыл порт 127.0.0.1:{}. {}",
                    settings.proxy_port, hint
                ));
            }
        }

        // 6. Проверка соединения (с повтором: единичный сброс на старте —
        //    не повод пугать ошибкой, 0.1.1).
        self.set_status("Проверка соединения…");
        let mut check = diagnostics::youtube_proxy_check(settings.proxy_port);
        if !check.0 {
            std::thread::sleep(Duration::from_millis(1500));
            check = diagnostics::youtube_proxy_check(settings.proxy_port);
        }

        let (generation, restart) = {
            let mut inner = self.lock();
            inner.phase = Phase::On;
            inner.error = None;
            if check.0 {
                inner.status = format!(
                    "YouTube ответил через прокси · 127.0.0.1:{}",
                    settings.proxy_port
                );
                inner.warning = startup_warning;
            } else {
                inner.status = "Прокси запущен · доступ к YouTube не подтверждён".to_string();
                let base = format!(
                    "Прокси запущен, но проверка YouTube не прошла: {}. \
                    Запустите диагностику в настройках: она покажет этап сбоя, \
                    сравнит прямой и проксированный TLS и сохранит точную строку curl.",
                    check.1
                );
                inner.warning = Some(match startup_warning {
                    Some(w) => format!("{} {}", base, w),
                    None => base,
                });
            }
            inner.generation += 1;
            let restart = inner.restart_pending;
            inner.restart_pending = false;
            (inner.generation, restart)
        };
        self.push_state();
        if restart {
            self.begin_restart();
        } else {
            self.spawn_monitor(generation);
        }
    }

    /// Порт занят: если слушает наш движок — останавливаем (своим сигналом
    /// либо админ-скриптом) и продолжаем; иначе — ошибка с владельцем.
    /// Лечит «осиротевший» root-движок, оставшийся при сброшенных флагах.
    ///
    /// 0.1.3: пользовательский lsof НЕ видит сокеты root-процессов macOS —
    /// раньше при слепом lsof мы падали в ошибку сразу и админ-скрипт
    /// (где lsof работает от root) никогда не запускался: порт 2093/53
    /// оставался занят «неизвестным владельцем» навсегда.
    fn free_engine_port(&self, port: u16) -> Result<(), String> {
        let owner = netutil::port_owner(port);
        let desc = owner
            .clone()
            .unwrap_or_else(|| "владелец неизвестен".to_string());
        let busy = || port_busy_message(port, &desc);

        match netutil::port_listener_pid(port) {
            Some(pid) => {
                let comm = engine::process_comm(pid).unwrap_or_default();
                if engine::comm_is_engine(&comm) {
                    // Свой процесс — без запроса пароля.
                    if engine::stop_engine_pid(pid) {
                        if netutil::port_is_free(port) {
                            engine::append_debug(&format!(
                                "start: остановлен осиротевший движок pid={}",
                                pid
                            ));
                            return Ok(());
                        }
                        let desc2 = netutil::port_owner(port).unwrap_or(desc);
                        return Err(port_busy_message(port, &desc2));
                    }
                    // Root-движок: сигнал не прошёл — админ-скрипт ниже.
                } else if !comm.is_empty() {
                    // Чужой видимый процесс — без запроса пароля.
                    return Err(busy());
                }
                // comm не прочитался (права на чужой процесс) — как при
                // слепом lsof: уходим в админ-скрипт, там всё видно от root.
            }
            None => { /* слепой lsof — админ-скрипт ниже */ }
        }
        self.set_status("Порт занят — останавливаю осиротевший движок…");
        match admin::run_admin(&admin::build_kill_only_script(port)) {
            Ok(out) if !out.contains("RU_YOUT_STOP_FAILED") => {
                if netutil::port_is_free(port) {
                    engine::append_debug(&format!(
                        "start: осиротевший движок остановлен админ-скриптом (порт {})",
                        port
                    ));
                    Ok(())
                } else {
                    Err(busy())
                }
            }
            Ok(_) => Err(format!(
                "Порт {} занят движком RU_YOUT, который не завершается. Завершите процесс вручную или перезагрузите Mac.",
                port
            )),
            Err(admin::AdminError::Cancelled) => Err(format!(
                "Порт {} занят движком RU_YOUT. Остановка не подтверждена (запрос администратора отменён) — повторите включение.",
                port
            )),
            Err(e) => Err(format!(
                "Не удалось остановить движок на порту {}: {}",
                port,
                e.message()
            )),
        }
    }

    /// Откат незавершённого включения (пользовательский движок и DNS).
    fn abort_enable(&self, root_launch: bool) {
        if !root_launch {
            self.stop_user_engine();
        }
        // DNS-резолвер: resolver-файлы в этом сценарии не применяются
        // (сбой случился до/в момент запроса) — но на всякий случай
        // останавливаем: без networksetup они никому не адресованы.
        self.stop_dns();
        let mut inner = self.lock();
        inner.settings.session_active = false;
        inner.settings.session_dns = false;
        inner.settings.save();
        inner.root_active = false;
    }

    // ------------------------------------------------------------------
    // Выключение
    // ------------------------------------------------------------------

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub fn stop_async(self: &Arc<Self>) {
        {
            let mut inner = self.lock();
            if inner.phase != Phase::On {
                return;
            }
            inner.phase = Phase::Starting;
            inner.status = "Отключение…".to_string();
            inner.warning = None;
            inner.error = None;
        }
        self.push_state();
        let app = self.clone();
        thread::Builder::new()
            .name("ru-yout-stop".into())
            .spawn(move || {
                if let Err(e) = app.restore_network() {
                    // 0.0.16: не сбрасываем признак сеанса — даём повторить.
                    let mut inner = app.lock();
                    inner.phase = Phase::On;
                    inner.status = "Отключение не завершено".to_string();
                    inner.warning = Some(format!(
                        "Не удалось восстановить настройки сети ({}). Повторите отключение и подтвердите системный запрос.",
                        e
                    ));
                    drop(inner);
                    app.push_state();
                    return;
                }
                app.finish_stop();
            })
            .ok();
    }

    /// Общая часть выключения после успешного восстановления сети.
    fn finish_stop(&self) {
        {
            let mut inner = self.lock();
            inner.generation += 1;
            if inner.root_active {
                // Движок от root остановлен скриптом восстановления.
                inner.root_active = false;
            }
        }
        self.stop_user_engine();
        self.stop_dns();
        {
            let mut inner = self.lock();
            inner.phase = Phase::Off;
            inner.status = "Обход DPI выключен".to_string();
            inner.warning = None;
            inner.error = None;
            inner.restart_pending = false;
            inner.restart_retry = false;
        }
        self.push_state();
    }

    /// Синхронное выключение для завершения приложения (главный поток).
    /// Возвращает false, если выйти нельзя (идёт операция или сеть не
    /// восстановилась) — приложение остаётся открытым (0.0.16).
    pub fn shutdown_for_quit(&self) -> bool {
        let phase = self.lock().phase;
        match phase {
            Phase::Starting => false,
            Phase::Off => true,
            Phase::On => {
                if let Err(e) = self.restore_network() {
                    let mut inner = self.lock();
                    inner.warning = Some(format!(
                        "Не удалось восстановить настройки сети ({}). Повторите отключение, затем выйдите.",
                        e
                    ));
                    drop(inner);
                    self.push_state();
                    return false;
                }
                self.finish_stop();
                true
            }
        }
    }

    /// Восстановление системной сети (с учётом флагов сеанса).
    fn restore_network(&self) -> Result<(), String> {
        let (active, dns, root_active) = {
            let inner = self.lock();
            (
                inner.settings.session_active,
                inner.settings.session_dns,
                inner.root_active,
            )
        };
        if !active && !root_active {
            return Ok(());
        }
        self.restore_network_with(dns)
    }

    fn restore_network_with(&self, restore_dns: bool) -> Result<(), String> {
        let port = self.lock().settings.proxy_port;
        let script = admin::build_disable_script(restore_dns, port);
        match admin::run_admin(&script) {
            Ok(_) => {
                let mut inner = self.lock();
                inner.settings.session_active = false;
                inner.settings.session_dns = false;
                inner.settings.save();
                inner.root_active = false;
                Ok(())
            }
            Err(e) => {
                engine::append_debug(&format!("disable: {}", e.message()));
                // Флаги НЕ сбрасываем (0.0.16): повторное отключение
                // обязано снова предложить восстановление.
                Err(e.message())
            }
        }
    }

    // ------------------------------------------------------------------
    // Мониторинг: движок не должен молча умереть
    // ------------------------------------------------------------------

    fn spawn_monitor(self: &Arc<Self>, generation: u64) {
        let app = self.clone();
        thread::Builder::new()
            .name("ru-yout-monitor".into())
            .spawn(move || loop {
                thread::sleep(Duration::from_secs(15));
                let (alive, gen, phase) = {
                    let mut inner = app.lock();
                    if inner.generation != generation || inner.phase != Phase::On {
                        (false, 0, Phase::Off)
                    } else {
                        let engine_ok = match &mut inner.engine {
                            Some(e) => e.is_running(),
                            // Движок от root: живость подтверждает порт.
                            None => true,
                        };
                        (engine_ok, inner.generation, inner.phase)
                    }
                };
                if !alive || gen != generation || phase != Phase::On {
                    return;
                }
                if !netutil::port_listening_timeout(
                    app.lock().settings.proxy_port,
                    Duration::from_millis(1500),
                ) {
                    let mut inner = app.lock();
                    if inner.generation == generation && inner.phase == Phase::On {
                        inner.warning = Some(
                            "Движок не отвечает. Нажмите кнопку, чтобы переподключиться."
                                .to_string(),
                        );
                        drop(inner);
                        app.push_state();
                    }
                    return;
                }
            })
            .ok();
    }

    // ------------------------------------------------------------------
    // Настройки
    // ------------------------------------------------------------------

    /// Сохранение изменений из формы настроек (стратегия и аргументы
    /// обрабатываются отдельными действиями — см. select_strategy/edit_args).
    pub fn save_settings(&self, mut new: Settings) {
        let old = {
            let mut inner = self.lock();
            // Флаги сеанса пользователь не редактирует.
            new.session_active = inner.settings.session_active;
            new.session_dns = inner.settings.session_dns;
            // Стратегия и аргументы меняются только через select_strategy /
            // edit_custom_args: сохранение формы не должно их сбрасывать.
            new.strategy = inner.settings.strategy.clone();
            new.custom_args = inner.settings.custom_args.clone();
            if !strategies::is_known_id(&new.strategy) {
                new.strategy = "auto".to_string();
            }
            if !crate::settings::DNS_MODES.contains(&new.dns_mode.as_str()) {
                new.dns_mode = "cloudflare".to_string();
            }
            let old = inner.settings.clone();
            inner.settings = new;
            inner.settings.save();
            old
        };
        if old.launch_at_login != self.lock().settings.launch_at_login {
            let enabled = self.lock().settings.launch_at_login;
            if !crate::launch_at_login::set_enabled(enabled) && enabled {
                let mut inner = self.lock();
                inner.warning =
                    Some("Не удалось настроить автозапуск при входе в macOS.".to_string());
                drop(inner);
            }
        }
        self.push_state();
    }

    /// Начинает перезапуск активного сеанса. Старый процесс остаётся
    /// единственным владельцем порта до успешного восстановления сети.
    fn begin_restart(self: &Arc<Self>) {
        {
            let mut inner = self.lock();
            if inner.phase != Phase::On {
                return;
            }
            inner.generation += 1;
            inner.phase = Phase::Starting;
            inner.status = "Применение стратегии…".to_string();
            inner.warning = None;
            inner.error = None;
            inner.restart_pending = false;
            inner.restart_retry = false;
        }
        self.push_state();
        let app = self.clone();
        let spawned = thread::Builder::new()
            .name("ru-yout-restart".into())
            .spawn(move || app.restart_worker());
        if spawned.is_err() {
            self.restart_failed("Не удалось запустить перезапуск стратегии.".to_string());
        }
    }

    fn restart_failed(self: &Arc<Self>, message: String) {
        let (phase, generation) = {
            let mut inner = self.lock();
            let old_session = inner.settings.session_active
                || inner.root_active
                || inner.engine.is_some();
            inner.phase = if old_session { Phase::On } else { Phase::Off };
            inner.status = if old_session {
                "Старый сеанс сохранён; стратегия не применена".to_string()
            } else {
                "Обход DPI выключен; стратегия не применена".to_string()
            };
            inner.error = Some(message);
            inner.restart_pending = false;
            inner.restart_retry = old_session;
            (inner.phase, inner.generation)
        };
        self.push_state();
        if phase == Phase::On {
            self.spawn_monitor(generation);
        }
    }

    /// Останавливает текущий сеанс до запуска нового. ROOT_PID и пользовательский
    /// child обрабатываются отдельно: disable script останавливает root-движок,
    /// а UserEngine::stop ждёт и при необходимости добивает свой процесс.
    fn stop_active_session(&self) -> Result<(), String> {
        // restore_network также останавливает root-движок, если флаги
        // сеанса уже были сброшены, но root_active ещё не очищен.
        self.restore_network()?;
        self.stop_user_engine();
        self.stop_dns();
        {
            let mut inner = self.lock();
            inner.root_active = false;
            inner.phase = Phase::Off;
            inner.status = "Обход DPI выключен".to_string();
            inner.warning = None;
            inner.error = None;
            inner.generation += 1;
            inner.restart_pending = false;
            inner.restart_retry = false;
        }
        self.push_state();
        Ok(())
    }

    fn restart_worker(self: Arc<Self>) {
        if let Err(error) = self.stop_active_session() {
            self.restart_failed(format!(
                "Не удалось остановить старый сеанс: {}. Повторите выбор стратегии.",
                error
            ));
            return;
        }
        self.start();
    }

    fn request_strategy_restart(self: &Arc<Self>) {
        let phase = self.lock().phase;
        match phase {
            Phase::On => self.begin_restart(),
            Phase::Starting => {
                self.lock().restart_pending = true;
                self.set_status("Стратегия будет применена после запуска…");
            }
            Phase::Off => {
                self.lock().restart_retry = false;
            }
        }
    }

    /// Выбор стратегии: пресет подставляет свои аргументы («Пользовательская»
    /// сохраняет текущий текст как отправную точку — как в 0.0.x). При активном
    /// сеансе старый движок останавливается до запуска нового, чтобы не осталось
    /// двух владельцев одного порта.
    pub fn select_strategy(self: &Arc<Self>, id: &str) {
        if !strategies::is_known_id(id) {
            return;
        }
        let changed = {
            let mut inner = self.lock();
            let old_strategy = inner.settings.strategy.clone();
            let old_custom = inner.settings.custom_args.clone();
            let new_custom = if id == "custom" {
                old_custom.clone()
            } else {
                strategies::strategy(id).args.to_string()
            };
            let changed = old_strategy.as_str() != id || old_custom != new_custom;
            if changed {
                inner.settings.strategy = id.to_string();
                inner.settings.custom_args = new_custom;
                inner.settings.save();
            }
            let retry = inner.restart_retry;
            changed || retry
        };
        self.push_state();
        if changed {
            self.request_strategy_restart();
        }
    }

    /// Правка пользовательских аргументов: любое отличие от пресета
    /// переключает стратегию на «Пользовательскую» (фикс бага 0.0.5 —
    /// выбор стратегии не должен сам себя переключать).
    pub fn edit_custom_args(self: &Arc<Self>, text: &str) {
        let text: String = text.chars().take(crate::settings::MAX_CUSTOM_ARGS).collect();
        let restart = {
            let mut inner = self.lock();
            let old_strategy = inner.settings.strategy.clone();
            let old_custom = inner.settings.custom_args.clone();
            let current = strategies::strategy(&old_strategy);
            let new_strategy = if current.id != "custom" && text != current.args {
                "custom".to_string()
            } else {
                old_strategy.clone()
            };
            let changed = old_strategy != new_strategy || old_custom != text;
            if changed {
                inner.settings.strategy = new_strategy;
                inner.settings.custom_args = text;
                inner.settings.save();
            }
            changed || inner.restart_retry
        };
        self.push_state();
        if restart {
            self.request_strategy_restart();
        }
    }

    // ------------------------------------------------------------------
    // Диагностика
    // ------------------------------------------------------------------

    pub fn run_diagnostics(self: &Arc<Self>) {
        {
            let mut inner = self.lock();
            if matches!(inner.diag, DiagState::Running) {
                return;
            }
            inner.diag = DiagState::Running;
        }
        self.push_state();
        let app = self.clone();
        thread::Builder::new()
            .name("ru-yout-diag".into())
            .spawn(move || {
                let (port, title) = {
                    let inner = app.lock();
                    (
                        inner.settings.proxy_port,
                        strategies::strategy(&inner.settings.strategy).title.to_string(),
                    )
                };
                let report = diagnostics::run(port, &title);
                {
                    let mut inner = app.lock();
                    inner.diag = DiagState::Done(report);
                }
                app.push_state();
            })
            .ok();
    }
}

/// Подсказка по логу: занят ли порт на самом деле (0.0.15).
fn port_busy_message(port: u16, owner: &str) -> String {
    format!(
        "Порт {} уже занят ({}). Закройте этот процесс или укажите свободный порт в настройках.",
        port, owner
    )
}

fn engine_bind_hint() -> String {
    let tail = engine::read_engine_log_tail(16 * 1024);
    if tail.contains("proxy: bind TCP listener: Address already in use") {
        "Движок не смог занять TCP-порт прокси: порт занят другим процессом.".to_string()
    } else {
        "Проверьте хвост лога в диагностике.".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_app() -> Arc<App> {
        // Каталог на каждый тест (поток): тесты не делят session-флаги.
        let dir = std::env::temp_dir().join(format!(
            "ru-yout-state-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("RU_YOUT_CONFIG_DIR", &dir);
        App::new(Arc::new(NullUi))
    }

    #[test]
    fn toggle_requires_engine_and_guards_phases() {
        let app = test_app();
        // Детерминизм: без network-настроек root не нужен (на macOS иначе
        // osascript показывает диалог пароля и тест зависает), а явный
        // RU_YOUT_ENGINE с несуществующим путём исключает находку движка.
        std::env::set_var("RU_YOUT_ENGINE", "/nonexistent/ru-yout-engine");
        {
            let mut inner = app.lock();
            inner.settings.configure_system_proxy = false;
            inner.settings.dns_mode = "off".into();
            inner.settings.dns_over_https = false;
        }
        assert_eq!(app.lock().phase, Phase::Off);
        // start() без движка падает в fail_start, а не зависает в Starting.
        app.start();
        // Ждём завершения рабочего потока.
        for _ in 0..100 {
            if app.lock().phase == Phase::Off && app.lock().error.is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let inner = app.lock();
        assert_eq!(inner.phase, Phase::Off);
        assert!(
            inner.error.as_deref().unwrap_or("").contains("Движок"),
            "ожидалась ошибка про движок: {:?}",
            inner.error
        );
        drop(inner);
        std::env::remove_var("RU_YOUT_ENGINE");
    }

    #[test]
    fn strategy_selection_applies_preset_and_keeps_custom() {
        let app = test_app();
        app.select_strategy("youtube");
        {
            let inner = app.lock();
            assert_eq!(inner.settings.strategy, "youtube");
            assert_eq!(inner.settings.custom_args, strategies::strategy("youtube").args);
        }
        // правка аргументов → «Пользовательская»
        app.edit_custom_args("--ttl 3");
        {
            let inner = app.lock();
            assert_eq!(inner.settings.strategy, "custom");
            assert_eq!(inner.settings.custom_args, "--ttl 3");
        }
        // возврат к пресету подставляет его аргументы
        app.select_strategy("soft");
        {
            let inner = app.lock();
            assert_eq!(inner.settings.strategy, "soft");
            assert_eq!(inner.settings.custom_args, strategies::strategy("soft").args);
        }
        // неизвестный id игнорируется
        app.select_strategy("нет");
        assert_eq!(app.lock().settings.strategy, "soft");
    }

    #[test]
    fn strategy_change_during_start_is_queued() {
        let app = test_app();
        app.lock().phase = Phase::Starting;
        app.select_strategy("soft");
        let inner = app.lock();
        assert_eq!(inner.phase, Phase::Starting);
        assert!(inner.restart_pending);
        assert_eq!(inner.settings.strategy, "soft");
    }

    #[test]
    fn editing_preset_args_equal_keeps_strategy() {
        let app = test_app();
        app.select_strategy("auto");
        let preset = strategies::strategy("auto").args.to_string();
        app.edit_custom_args(&preset);
        assert_eq!(app.lock().settings.strategy, "auto", "та же строка — не правка");
    }

    #[test]
    fn restart_retry_requires_a_saved_session() {
        let app = test_app();
        {
            let mut inner = app.lock();
            inner.phase = Phase::Starting;
            inner.settings.session_active = false;
            inner.root_active = false;
            inner.engine = None;
            inner.restart_retry = true;
        }
        app.restart_failed("test failure".into());
        let inner = app.lock();
        assert_eq!(inner.phase, Phase::Off);
        assert!(!inner.restart_retry);
    }

    #[test]
    fn same_strategy_and_same_args_can_queue_retry() {
        let app = test_app();
        {
            let mut inner = app.lock();
            inner.phase = Phase::Starting;
            inner.restart_retry = true;
            inner.settings.strategy = "soft".into();
            inner.settings.custom_args = strategies::strategy("soft").args.to_string();
        }
        app.select_strategy("soft");
        assert!(app.lock().restart_pending);

        {
            let mut inner = app.lock();
            inner.restart_pending = false;
            inner.restart_retry = true;
            inner.settings.strategy = "custom".into();
            inner.settings.custom_args = "--ttl 3".into();
        }
        app.edit_custom_args("--ttl 3");
        assert!(app.lock().restart_pending);
    }

    #[test]
    fn finish_stop_clears_restart_retry() {
        let app = test_app();
        {
            let mut inner = app.lock();
            inner.phase = Phase::On;
            inner.root_active = false;
            inner.engine = None;
            inner.restart_retry = true;
        }
        app.finish_stop();
        assert_eq!(app.lock().phase, Phase::Off);
        assert!(!app.lock().restart_retry);
    }

    #[test]
    fn save_settings_preserves_session_flags() {
        let app = test_app();
        {
            let mut inner = app.lock();
            inner.settings.session_active = true;
            inner.settings.session_dns = true;
        }
        let mut new = Settings::default();
        new.proxy_port = 9999;
        new.dns_mode = "yandex".into();
        app.save_settings(new);
        let inner = app.lock();
        assert_eq!(inner.settings.proxy_port, 9999);
        assert_eq!(inner.settings.dns_mode, "yandex");
        assert!(inner.settings.session_active);
        assert!(inner.settings.session_dns);
    }

    #[test]
    fn invalid_dns_mode_falls_back() {
        let app = test_app();
        let mut new = Settings::default();
        new.dns_mode = "evil".into();
        app.save_settings(new);
        assert_eq!(app.lock().settings.dns_mode, "cloudflare");
    }

    #[test]
    fn quit_when_off_is_allowed() {
        let app = test_app();
        assert!(app.shutdown_for_quit());
    }

    #[test]
    fn diagnostics_state_machine() {
        let app = test_app();
        app.run_diagnostics();
        assert!(matches!(app.lock().diag, DiagState::Running));
        // повторный запуск игнорируется
        app.run_diagnostics();
        for _ in 0..600 {
            if matches!(app.lock().diag, DiagState::Done(_)) {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let diag = app.lock().diag.clone();
        match diag {
            DiagState::Done(text) => assert!(text.contains("Диагностика RU_YOUT")),
            other => panic!("диагностика не завершилась: {:?}", other),
        }
    }
}
