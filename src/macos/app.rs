//! Жизненный цикл приложения: NSApplication, окно, меню, делегат, run loop.

use crate::macos::ffi::*;
use crate::macos::webview::{self, WebUi};
use crate::state::App;
use std::sync::atomic::Ordering;
use std::time::Duration;

/// Вебвью для тика насоса состояния (главный поток).
static WEBVIEW: std::sync::atomic::AtomicPtr<()> = std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());

/// Тик NSTimer: выполняет всё, что фоновые потоки отложили через push_pending.
extern "C" fn ui_pump_tick(_this: Id, _sel: Sel, _timer: Id) {
    for js in take_pending() {
        let ptr = WEBVIEW.load(Ordering::SeqCst) as Id;
        if !ptr.is_null() {
            unsafe { SendId(ptr).evaluate_js(&js) };
        }
    }
}

const WINDOW_WIDTH: f64 = 460.0;
const WINDOW_HEIGHT: f64 = 640.0;
const HTML: &str = include_str!("../../assets/app.html");

// ---------------------------------------------------------------------------
// Делегат приложения
// ---------------------------------------------------------------------------

/// Вызывается AppKit при закрытии последнего окна → выход.
extern "C" fn should_terminate_after_last(_this: Id, _sel: Sel, _sender: Id) -> i8 {
    1
}

/// Вызывается при завершении приложения (Cmd+Q / terminate).
/// Возвращает NSInteger: 0 = отменить выход, 1 = завершить сейчас.
extern "C" fn should_terminate(_this: Id, _sel: Sel, _sender: Id) -> i64 {
    let app = match webview::app_ref() {
        Some(a) => a,
        None => return 1,
    };
    // Операция ещё идёт — выйти нельзя, сообщаем в интерфейс (0.0.16).
    if app.lock().phase == crate::state::Phase::Starting {
        {
            let mut inner = app.lock();
            inner.warning = Some(
                "Операция ещё выполняется — дождитесь её завершения, затем выйдите."
                    .to_string(),
            );
        }
        app.push_state();
        return 0;
    }
    if app.shutdown_for_quit() {
        1
    } else {
        // Сеть не восстановилась: остаёмся, приложение уже показало
        // предупреждение с просьбой повторить отключение.
        app.push_state();
        0
    }
}

unsafe fn register_app_delegate() -> Id {
    register_class(
        "RU_YOUTAppDelegate",
        "NSObject",
        &[
            (
                "applicationShouldTerminateAfterLastWindowClosed:",
                should_terminate_after_last as Imp,
                "c@:@",
            ),
            (
                "applicationShouldTerminate:",
                should_terminate as Imp,
                "q@:@",
            ),
        ],
    )
}

// ---------------------------------------------------------------------------
// Меню
// ---------------------------------------------------------------------------

unsafe fn add_item(menu: Id, title: &str, action: &str, key: &str) {
    let item: Id = send0(class("NSMenuItem"), "new");
    send1::<()>(item, "setTitle:", ns_string(title));
    send_sel::<()>(item, "setAction:", selector(action));
    send1::<()>(item, "setKeyEquivalent:", ns_string(key));
    send1::<()>(menu, "addItem:", item);
}

unsafe fn build_menu(app: Id) {
    let main_menu: Id = send0(class("NSMenu"), "new");

    // Меню приложения
    let app_item: Id = send0(class("NSMenuItem"), "new");
    let app_sub: Id = send0(class("NSMenu"), "new");
    send1::<()>(app_sub, "setTitle:", ns_string("RU_YOUT"));
    add_item(app_sub, "О RU_YOUT…", "orderFrontStandardAboutPanel:", "");
    add_item(app_sub, "Выход RU_YOUT", "terminate:", "q");
    send1::<()>(app_item, "setSubmenu:", app_sub);
    send1::<()>(main_menu, "addItem:", app_item);

    // Правка (копирование/вставка в полях интерфейса)
    let edit_item: Id = send0(class("NSMenuItem"), "new");
    let edit_sub: Id = send0(class("NSMenu"), "new");
    send1::<()>(edit_sub, "setTitle:", ns_string("Правка"));
    add_item(edit_sub, "Отменить", "undo:", "z");
    add_item(edit_sub, "Вырезать", "cut:", "x");
    add_item(edit_sub, "Копировать", "copy:", "c");
    add_item(edit_sub, "Вставить", "paste:", "v");
    add_item(edit_sub, "Выделить всё", "selectAll:", "a");
    send1::<()>(edit_item, "setSubmenu:", edit_sub);
    send1::<()>(main_menu, "addItem:", edit_item);

    // Окно
    let win_item: Id = send0(class("NSMenuItem"), "new");
    let win_sub: Id = send0(class("NSMenu"), "new");
    send1::<()>(win_sub, "setTitle:", ns_string("Окно"));
    add_item(win_sub, "Свернуть", "performMiniaturize:", "m");
    add_item(win_sub, "В развернутом виде", "zoom:", "");
    send1::<()>(win_item, "setSubmenu:", win_sub);
    send1::<()>(main_menu, "addItem:", win_item);

    send1::<()>(app, "setMainMenu:", main_menu);
}

// ---------------------------------------------------------------------------
// Окно
// ---------------------------------------------------------------------------

unsafe fn create_window() -> Id {
    let rect = NSRect::new(0.0, 0.0, WINDOW_WIDTH, WINDOW_HEIGHT);
    let alloc: Id = send0(class("NSWindow"), "alloc");
    // Titled | Closable | Miniaturizable = 1|2|4
    let win: Id = send_window_init(
        alloc,
        "initWithContentRect:styleMask:backing:defer:",
        rect,
        1 | 2 | 4,
        2, // NSBackingStoreBuffered
        0,
    );
    send1::<()>(win, "setTitle:", ns_string("RU_YOUT"));
    // Не освобождать окно при закрытии: ссылка живёт весь процесс.
    send1_bool::<()>(win, "setReleasedWhenClosed:", 0);
    send0::<()>(win, "center");
    win
}

// ---------------------------------------------------------------------------
// Запуск
// ---------------------------------------------------------------------------

/// Создаёт приложение, окно и интерфейс; запускает run loop.
/// Возвращает код выхода (0 — штатный выход / smoke OK, 1 — сбой smoke).
/// Второй запуск: активировать уже открытый экземпляр (окно — на передний
/// план), если он найден по bundle id.
pub fn activate_existing() {
    unsafe {
        let bundle_id = ns_string("com.github.alexxxmay.ru-yout");
        let list = send1::<Id>(
            class("NSRunningApplication"),
            "runningApplicationsWithBundleIdentifier:",
            bundle_id,
        );
        if list.is_null() {
            return;
        }
        let app = send0::<Id>(list, "firstObject");
        if !app.is_null() {
            // activateIgnoringOtherApps: YES
            send1_i64::<i8>(app, "activateIgnoringOtherApps:", 1);
        }
    }
}

pub fn run(smoke: bool) -> i32 {
    webview::SMOKE.store(smoke, Ordering::SeqCst);
    let pool = autorelease_pool_push();

    unsafe {
        let app: Id = send0(class("NSApplication"), "sharedApplication");
        // NSApplicationActivationRegular = 0
        send1_i64::<i8>(app, "setActivationPolicy:", 0);

        let delegate = register_app_delegate();
        build_menu(app);
        send1::<()>(app, "setDelegate:", delegate);

        let win = create_window();
        let content: Id = send0(win, "contentView");
        let bounds: NSRect = send0_rect(content, "bounds");

        // Состояние приложения создаётся ДО загрузки HTML: сообщение
        // «ready» из JS сразу получит ответ.
        let html = HTML;
        let webview_id = webview::create_webview(bounds, html);
        let ui = WebUi::new(webview_id);
        let app_state = App::new(ui);
        webview::set_app(&app_state);
        WEBVIEW.store(webview_id as *mut (), Ordering::SeqCst);

        // Насос состояния: 20 раз в секунду разбираем очередь push_pending.
        // Таймер живёт в run loop главного потока (общие режимы — работает
        // и во время отслеживания меню).
        let pump_cls = register_class(
            "RU_YOUTUiPump",
            "NSObject",
            &[("tick:", ui_pump_tick as Imp, "v@:@")],
        );
        let pump: Id = send0(pump_cls, "new");
        let timer: Id = send_timer(
            class("NSTimer"),
            "timerWithTimeInterval:target:selector:userInfo:repeats:",
            0.05,
            pump,
            selector("tick:"),
            std::ptr::null_mut(),
            1,
        );
        let run_loop: Id = send0(class("NSRunLoop"), "currentRunLoop");
        send2::<()>(
            run_loop,
            "addTimer:forMode:",
            timer,
            ns_string("kCFRunLoopCommonModes"),
        );

        send1::<()>(content, "addSubview:", webview_id);
        send1::<()>(win, "makeKeyAndOrderFront:", std::ptr::null_mut());
        send1_bool::<()>(app, "activateIgnoringOtherApps:", 1);

        if smoke {
            // Страховка: если мост не поднялся — падаем с ошибкой.
            std::thread::spawn(|| {
                std::thread::sleep(Duration::from_secs(30));
                if !webview::APPLIED.load(Ordering::SeqCst) {
                    eprintln!("SMOKE FAIL: интерфейс не подтвердил готовность за 30 с");
                    std::process::exit(1);
                }
            });
        }

        // Блокирующий цикл событий. Завершается через terminate
        // (делегат) или stop: (smoke-тест).
        send0::<()>(app, "run");

        autorelease_pool_pop(pool);

        if smoke {
            if webview::APPLIED.load(Ordering::SeqCst) {
                println!("SMOKE OK: окно, мост JS↔Rust и применение состояния работают");
                0
            } else {
                eprintln!("SMOKE FAIL: run loop завершился без подтверждения интерфейса");
                1
            }
        } else {
            0
        }
    }
}

#[cfg(test)]
mod tests {
    // macOS-специфичные тесты запускаются только в сборке под macOS;
    // базовая логика меню/окна проверяется smoke-тестом в CI.
}
