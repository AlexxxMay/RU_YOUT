//! macOS-специфичная часть: FFI Objective-C, окно, WKWebView-мост.

#[cfg(target_os = "macos")]
pub mod app;
pub mod ffi;
pub mod webview;
