//! Тонкая обёртка над Objective-C runtime для macOS.
//!
//! Вся FFI-часть приложения написана вручную (без внешних крейтов — в
//! песочнице нет доступа к crates.io) и следует соглашениям ABI macOS:
//!   * `objc_msgSend` приводится к конкретному типу функции перед вызовом;
//!   * BOOL передаётся как i8 (0/1) — совместимо с x86_64 и arm64;
//!   * структурные аргументы/возвраты (NSRect) описаны `#[repr(C)]` и
//!     соответствуют C ABI обеих архитектур.
//!
//! Доступ к объектам Cocoa разрешён только с главного потока (run loop);
//! фоновые потоки откладывают работу в очередь `push_pending`, которую
//! главный поток разбирает тиком NSTimer.

#![allow(non_camel_case_types)]

use std::ffi::{c_char, c_void, CStr, CString};
use std::sync::Mutex;
use std::sync::atomic::{AtomicPtr, Ordering};

pub type Id = *mut c_void;
pub type Sel = *mut c_void;
pub type Imp = *mut c_void;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct NSPoint {
    pub x: f64,
    pub y: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct NSSize {
    pub width: f64,
    pub height: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct NSRect {
    pub origin: NSPoint,
    pub size: NSSize,
}

impl NSRect {
    pub fn new(x: f64, y: f64, width: f64, height: f64) -> NSRect {
        NSRect {
            origin: NSPoint { x, y },
            size: NSSize { width, height },
        }
    }
}

/// Обёртка для переноса указателя ObjC-объекта в замыкание главного
/// потока (объекты используются только на главном потоке).
#[derive(Clone, Copy)]
pub struct SendId(pub Id);
unsafe impl Send for SendId {}
unsafe impl Sync for SendId {}

impl SendId {
    /// evaluateJavaScript:completionHandler: с nil-обработчиком
    /// (вызывать только на главном потоке).
    pub unsafe fn evaluate_js(self, script: &str) {
        let ns = ns_string(script);
        send2::<()>(
            self.0,
            "evaluateJavaScript:completionHandler:",
            ns,
            std::ptr::null_mut(),
        );
    }
}

#[link(name = "objc")]
extern "C" {
    fn objc_getClass(name: *const c_char) -> Id;
    fn sel_registerName(name: *const c_char) -> Sel;
    fn objc_msgSend();
    fn objc_allocateClassPair(superclass: Id, name: *const c_char, extra: usize) -> Id;
    fn class_addMethod(cls: Id, name: Sel, imp: Imp, types: *const c_char) -> i8;
    fn objc_registerClassPair(cls: Id);
    fn objc_autoreleasePoolPush() -> *mut c_void;
    fn objc_autoreleasePoolPop(pool: *mut c_void);
}

// Очередь JavaScript-фрагментов, ждущих главного потока: избавляемся от
// прямых вызовов dispatch_* (их разрешение для x86_64 ненадёжно), состояние
// «прокачивает» NSTimer в главном run loop (см. macos::app).
static PENDING: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Отложить выполнение JS до ближайшего тика главного цикла.
pub fn push_pending(js: String) {
    PENDING.lock().unwrap_or_else(|e| e.into_inner()).push(js);
}

/// Забрать всё отложенное (вызывать только на главном потоке).
pub fn take_pending() -> Vec<String> {
    let mut q = PENDING.lock().unwrap_or_else(|e| e.into_inner());
    std::mem::take(&mut *q)
}

pub fn class(name: &str) -> Id {
    let c = CString::new(name).expect("имя класса без NUL");
    unsafe { objc_getClass(c.as_ptr()) }
}

pub fn selector(name: &str) -> Sel {
    let c = CString::new(name).expect("имя селектора без NUL");
    unsafe { sel_registerName(c.as_ptr()) }
}

// ---------------------------------------------------------------------------
// Приведения objc_msgSend к нужным сигнатурам
// ---------------------------------------------------------------------------

pub unsafe fn send0<R: Copy>(obj: Id, name: &str) -> R {
    let f: extern "C" fn(Id, Sel) -> R = std::mem::transmute(objc_msgSend as *const () as usize);
    f(obj, selector(name))
}

/// Возврат структуры >16 байт (NSRect,32 байта): на x86_64 SysV такой
/// возврат идёт через скрытый указатель (sret) и требует `objc_msgSend_stret`
/// — обычный `objc_msgSend` рушит стек и падает (SIGSEGV). На arm64
/// структуры возвращает обычный `objc_msgSend`.
pub unsafe fn send0_rect(obj: Id, name: &str) -> NSRect {
    #[cfg(target_arch = "x86_64")]
    {
        extern "C" {
            fn objc_msgSend_stret();
        }
        let f: extern "C" fn(*mut NSRect, Id, Sel) =
            std::mem::transmute(objc_msgSend_stret as *const () as usize);
        let mut out = std::mem::MaybeUninit::<NSRect>::uninit();
        f(out.as_mut_ptr(), obj, selector(name));
        out.assume_init()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = name;
        send0(obj, name)
    }
}

pub unsafe fn send1<R: Copy>(obj: Id, name: &str, a: Id) -> R {
    let f: extern "C" fn(Id, Sel, Id) -> R = std::mem::transmute(objc_msgSend as *const () as usize);
    f(obj, selector(name), a)
}

pub unsafe fn send1_i64<R: Copy>(obj: Id, name: &str, a: i64) -> R {
    let f: extern "C" fn(Id, Sel, i64) -> R = std::mem::transmute(objc_msgSend as *const () as usize);
    f(obj, selector(name), a)
}

pub unsafe fn send1_usize<R: Copy>(obj: Id, name: &str, a: usize) -> R {
    let f: extern "C" fn(Id, Sel, usize) -> R = std::mem::transmute(objc_msgSend as *const () as usize);
    f(obj, selector(name), a)
}

/// Аргумент BOOL (0/1).
pub unsafe fn send1_bool<R: Copy>(obj: Id, name: &str, a: i8) -> R {
    let f: extern "C" fn(Id, Sel, i8) -> R = std::mem::transmute(objc_msgSend as *const () as usize);
    f(obj, selector(name), a)
}

pub unsafe fn send2<R: Copy>(obj: Id, name: &str, a: Id, b: Id) -> R {
    let f: extern "C" fn(Id, Sel, Id, Id) -> R = std::mem::transmute(objc_msgSend as *const () as usize);
    f(obj, selector(name), a, b)
}

pub unsafe fn send_sel<R: Copy>(obj: Id, name: &str, action: Sel) -> R {
    let f: extern "C" fn(Id, Sel, Sel) -> R = std::mem::transmute(objc_msgSend as *const () as usize);
    f(obj, selector(name), action)
}

/// Вызов с аргументами (f64, Id, Sel, Id, u8) — конструкторы NSTimer.
pub unsafe fn send_timer<R: Copy>(
    obj: Id,
    name: &str,
    interval: f64,
    target: Id,
    action: Sel,
    info: Id,
    repeats: u8,
) -> R {
    let f: extern "C" fn(Id, Sel, f64, Id, Sel, Id, u8) -> R =
        std::mem::transmute(objc_msgSend as *const () as usize);
    f(obj, selector(name), interval, target, action, info, repeats)
}

pub unsafe fn send_rect<R: Copy>(obj: Id, name: &str, rect: NSRect, a: Id) -> R {
    let f: extern "C" fn(Id, Sel, NSRect, Id) -> R = std::mem::transmute(objc_msgSend as *const () as usize);
    f(obj, selector(name), rect, a)
}

pub unsafe fn send_window_init(
    obj: Id,
    name: &str,
    rect: NSRect,
    style: usize,
    backing: usize,
    defer: i8,
) -> Id {
    let f: extern "C" fn(Id, Sel, NSRect, usize, usize, i8) -> Id =
        std::mem::transmute(objc_msgSend as *const () as usize);
    f(obj, selector(name), rect, style, backing, defer)
}

// ---------------------------------------------------------------------------
// NSString
// ---------------------------------------------------------------------------

pub unsafe fn ns_string(s: &str) -> Id {
    // Cocoa не принимает внутренние NUL — заменяем на пробел.
    let clean: String = s.chars().map(|c| if c == '\0' { ' ' } else { c }).collect();
    let c = CString::new(clean).unwrap_or_default();
    send1::<Id>(class("NSString"), "stringWithUTF8String:", c.as_ptr() as Id)
}

pub unsafe fn rust_string(obj: Id) -> String {
    if obj.is_null() {
        return String::new();
    }
    let ptr: *const c_char = send0(obj, "UTF8String");
    if ptr.is_null() {
        return String::new();
    }
    CStr::from_ptr(ptr).to_string_lossy().into_owned()
}

// ---------------------------------------------------------------------------
// Реестр классов
// ---------------------------------------------------------------------------

static CLASS_REGISTERED: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

pub unsafe fn register_class(name: &str, super_name: &str, methods: &[(&str, Imp, &str)]) -> Id {
    let cname = CString::new(name).unwrap();
    // Повторная регистрация запрещена — возвращаем существующий класс.
    let existing = objc_getClass(cname.as_ptr());
    if !existing.is_null() {
        return existing;
    }
    let super_cls = class(super_name);
    let cls = objc_allocateClassPair(super_cls, cname.as_ptr(), 0);
    if cls.is_null() {
        return objc_getClass(cname.as_ptr());
    }
    for (sel_name, imp, types) in methods {
        let csel = CString::new(*sel_name).unwrap();
        let ctypes = CString::new(*types).unwrap();
        class_addMethod(cls, sel_registerName(csel.as_ptr()), *imp, ctypes.as_ptr());
    }
    objc_registerClassPair(cls);
    CLASS_REGISTERED.store(cls as *mut c_void, Ordering::SeqCst);
    cls
}

pub fn autorelease_pool_push() -> *mut c_void {
    unsafe { objc_autoreleasePoolPush() }
}

pub fn autorelease_pool_pop(pool: *mut c_void) {
    unsafe { objc_autoreleasePoolPop(pool) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rect_layout_is_c_compatible() {
        assert_eq!(std::mem::size_of::<NSRect>(), 32);
        assert_eq!(std::mem::align_of::<NSRect>(), 8);
    }

    #[test]
    fn send_id_is_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<SendId>();
    }

    #[test]
    fn pending_queue_roundtrip() {
        push_pending("alpha".into());
        push_pending("beta".into());
        let items = take_pending();
        assert_eq!(items, vec!["alpha".to_string(), "beta".to_string()]);
        assert!(take_pending().is_empty());
    }
}
