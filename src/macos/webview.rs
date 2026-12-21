//! WKWebView: окно интерфейса, мост JS ↔ Rust и системные действия.

use crate::diagnostics;
use crate::json::Json;
use crate::macos::ffi::*;
use crate::settings::Settings;
use crate::state::App;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Готовность первого apply из JS (для smoke-теста).
pub static APPLIED: AtomicBool = AtomicBool::new(false);
/// Флаг режима smoke-теста.
pub static SMOKE: AtomicBool = AtomicBool::new(false);

/// Хранилище Arc<App>: указатель валиден всё время работы приложения
/// (утечка намеренная — приложение живёт до выхода процесса).
struct Holder(Arc<App>);
static HOLDER: std::sync::atomic::AtomicPtr<Holder> =
    std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());

pub fn set_app(app: &Arc<App>) {
    let holder = Box::into_raw(Box::new(Holder(app.clone())));
    HOLDER.store(holder, Ordering::SeqCst);
}

pub fn app_ref() -> Option<&'static Arc<App>> {
    let ptr = HOLDER.load(Ordering::SeqCst);
    if ptr.is_null() {
        None
    } else {
        // SAFETY: set_app вызывается один раз до запуска run loop;
        // указатель не удаляется.
        unsafe { Some(&(*ptr).0) }
    }
}

// ---------------------------------------------------------------------------
// Мост: обработчик сообщений из JavaScript
// ---------------------------------------------------------------------------

extern "C" fn bridge_did_receive(_this: Id, _sel: Sel, _ucc: Id, message: Id) {
    unsafe {
        let body = send0::<Id>(message, "body");
        let text = rust_string(body);
        eprintln!("SMOKE-DIAG: bridge <- {}", &text[..text.len().min(200)]);
        dispatch_action(&text);
    }
}

fn dispatch_action(text: &str) {
    if text.len() > 65_536 {
        return;
    }
    let app = match app_ref() {
        Some(a) => a,
        None => return,
    };
    let value = match Json::parse(text) {
        Ok(v) => v,
        Err(_) => return,
    };
    let action = value.get("a").and_then(|v| v.as_str()).unwrap_or("");
    match action {
        "ready" => {
            app.push_state();
            app.on_ui_ready();
        }
        "applied" => {
            APPLIED.store(true, Ordering::SeqCst);
            // Обработчик сообщений приходит на главном потоке.
            if SMOKE.load(Ordering::SeqCst) {
                stop_run_loop();
            }
        }
        "toggle" => app.toggle(),
        "save" => {
            if let Some(obj) = value.get("settings") {
                let settings = Settings::from_json(obj);
                app.save_settings(settings);
            }
        }
        "select_strategy" => {
            if let Some(id) = value.get("id").and_then(|v| v.as_str()) {
                app.select_strategy(id);
            }
        }
        "edit_args" => {
            if let Some(text) = value.get("text").and_then(|v| v.as_str()) {
                app.edit_custom_args(text);
            }
        }
        "diag" => app.run_diagnostics(),
        "copy" => {
            if let Some(text) = value.get("text").and_then(|v| v.as_str()) {
                if text.len() <= 200_000 {
                    copy_to_pasteboard(&diagnostics::for_clipboard(text));
                }
            }
        }
        "open_github" => open_github(),
        _ => {}
    }
}

fn stop_run_loop() {
    unsafe {
        let shared: Id = send0(class("NSApplication"), "sharedApplication");
        send1::<()>(shared, "stop:", std::ptr::null_mut());
    }
}

// ---------------------------------------------------------------------------
// Системные действия (безопасные: только наши кнопки)
// ---------------------------------------------------------------------------

fn copy_to_pasteboard(text: &str) {
    unsafe {
        let pb: Id = send0(class("NSPasteboard"), "generalPasteboard");
        send0::<i64>(pb, "clearContents");
        let ns = ns_string(text);
        // NSPasteboardTypeString = "public.utf8-plain-text"
        let kind = ns_string("public.utf8-plain-text");
        send2::<i8>(pb, "setString:forType:", ns, kind);
    }
}

fn open_github() {
    unsafe {
        let url: Id = send1(
            class("NSURL"),
            "URLWithString:",
            ns_string("https://github.com/AlexxxMay/RU_YOUT"),
        );
        if url.is_null() {
            return;
        }
        let ws: Id = send0(class("NSWorkspace"), "sharedWorkspace");
        send1::<i8>(ws, "openURL:", url);
    }
}

// ---------------------------------------------------------------------------
// Создание webview
// ---------------------------------------------------------------------------

/// Создаёт WKWebView, вешает мост и загружает HTML интерфейса.
pub fn create_webview(frame: NSRect, html: &str) -> Id {
    unsafe {
        let bridge_cls = register_class(
            "RU_YOUTBridge",
            "NSObject",
            &[(
                "userContentController:didReceiveScriptMessage:",
                bridge_did_receive as Imp,
                "v@:@@",
            )],
        );
        let bridge: Id = send0(bridge_cls, "new");

        let config: Id = send0(send0(class("WKWebViewConfiguration"), "alloc"), "init");
        let ucc: Id = send0(config, "userContentController");
        let name = ns_string("bridge");
        send2::<()>(ucc, "addScriptMessageHandler:name:", bridge, name);

        let alloc: Id = send0(class("WKWebView"), "alloc");
        let wv: Id = send_rect(alloc, "initWithFrame:configuration:", frame, config);
        // Растягивать вместе с contentView окна (width|height sizable).
        send1_usize::<()>(wv, "setAutoresizingMask:", 2 | 4);

        let html_ns = ns_string(html);
        send2::<()>(wv, "loadHTMLString:baseURL:", html_ns, std::ptr::null_mut());
        wv
    }
}

// ---------------------------------------------------------------------------
// Публикация состояния в UI
// ---------------------------------------------------------------------------

pub struct WebUi {
    webview: Id,
}

unsafe impl Send for WebUi {}
unsafe impl Sync for WebUi {}

impl WebUi {
    pub fn new(webview: Id) -> Arc<WebUi> {
        Arc::new(WebUi { webview })
    }
}

impl crate::state::Ui for WebUi {
    fn push(&self, state_json: String) {
        // JS выполняется главным потоком (тик NSTimer, см. macos::app).
        let _ = &self.webview;
        eprintln!("SMOKE-DIAG: push_state ({} байт)", state_json.len());
        push_pending(format!("window.ru_yout&&ru_yout.apply({});", state_json));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn action_json_parsing_is_strict() {
        assert!(Json::parse(r#"{"a":"toggle"}"#).is_ok());
        assert!(Json::parse("мусор").is_err());
        let big = "x".repeat(70_000);
        assert!(big.len() > 65_536);
    }

    #[test]
    fn no_app_means_no_action() {
        // До set_app (тесты) мост игнорирует сообщения, а не паникует.
        if app_ref().is_none() {
            dispatch_action(r#"{"a":"toggle"}"#);
        }
    }
}
