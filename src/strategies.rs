//! Стратегии обхода DPI — каталог пресетов и сборка аргументов движка.
//!
//! Пресеты построены на рабочих конфигурациях сообщества (ntc.party,
//! ByeDPIAndroid, byebyedpi.org, zapret/GoodbyeDPI, 2026) и полностью
//! повторяют проверенные наборы RU_YOUT 0.0.x. Методы, доступные в
//! macOS-сборке движка: split / disorder / oob / disoob / tlsrec /
//! tlsminor / fake (raw-сокет, нужен root) / mod-http.
//!
//! Отклонённые при анализе добавления (см. docs/BYPASS_METHODS.md):
//!   * `--md5sig` — путь установки TCP_MD5SIG в движке реализован только
//!     для Linux (vmsplice/splice), на macOS это no-op;
//!   * `--mod-http` — YouTube и видеохосты ходят по TLS, изменение
//!     HTTP-заголовков бесполезно;
//!   * `--udp-fake` — QUIC (UDP 443) отключается в браузере, а не движком.

/// Стратегия: идентификатор, заголовок, подзаголовок и аргументы движка.
#[derive(Debug, Clone, PartialEq)]
pub struct Strategy {
    pub id: &'static str,
    pub title: &'static str,
    pub subtitle: &'static str,
    pub args: &'static str,
}

/// Каталог стратегий. Порядок определяет порядок в интерфейсе.
pub const CATALOG: &[Strategy] = &[
    Strategy {
        id: "auto",
        title: "Авто (рекомендуется)",
        subtitle: "Мягкий старт, автоматическая эскалация методов при блокировке",
        args: concat!(
            "--auto-mode=o,s --tls-timeout 4 --proto=t,h",
            " --disorder 1 --split 1+s --oob 2+s --tlsrec 1+s",
            " --auto=t,r,s --auto-mode=o,s",
            " --split 1+s --disorder 3+s --split 6+s --oob 9+s --tlsrec 3+s",
            " --auto=t,s --auto-mode=o,s",
            " --split 1+s --oob 2+s --disoob 3+s --split 6+s --tlsrec 1+s"
        ),
    },
    Strategy {
        id: "youtube",
        title: "YouTube",
        subtitle: "Для сайта и плеера: цепочки разбиения + повторные попытки",
        args: concat!(
            "--auto-mode=o,s --tls-timeout 4 --proto=t,h",
            " --oob 2+s --split 1+s --tlsrec 1+s",
            " --auto=t,r,s --auto-mode=o,s",
            " --disorder 1 --split 1+s --oob 3+s --split 6+s --tlsrec 3+s",
            " --auto=t,s --auto-mode=o,s",
            " --split 1+s --disoob 3+s --split 6+s --oob 9+s --tlsrec 1+s"
        ),
    },
    Strategy {
        id: "youtube-video",
        title: "YouTube Видео (googlevideo)",
        subtitle: "Если сайт открыт, а видео висят: усиленная обработка именно видеодоменов",
        args: concat!(
            "--auto-mode=o,s --tls-timeout 4 --proto=t,h",
            " --hosts ':youtube.com googlevideo.com youtu.be ytimg.com ggpht.com youtubei.googleapis.com'",
            " --split 1+s --split 3+s --split 6+s --split 9+s --split 12+s --oob 15+s --tlsrec 1+s",
            " --auto=t,r,s --auto-mode=o,s",
            " --disorder 1 --split 1+s --oob 3+s --split 6+s --tlsrec 3+s",
            " --auto=t,s --auto-mode=o,s",
            " --split 1+s --disoob 3+s --split 6+s --oob 9+s --split 12+s --tlsrec 1+s"
        ),
    },
    Strategy {
        id: "mts",
        title: "МТС (домашний)",
        subtitle: "Для домашнего МТС/МГТС: fake-пакеты с чужим SNI + OOB-цепочки (запуск движка от root)",
        args: concat!(
            "--auto-mode=o,s --tls-timeout 4 --proto=t,h",
            " --ttl 5 --fake 1+s --split 4+s --disorder 8+s --oob 12+s --tlsrec 1+s --tlsrec 3+s",
            " --auto=t,r,s --auto-mode=o,s",
            " --fake-sni www.microsoft.com --fake-tls-mod orig --fake 1+s --split 3+s --oob 6+s --tlsrec 1+s",
            " --auto=t,s --auto-mode=o,s",
            " --oob 2+s --disoob 5+s --split 9+s --disorder 15+s --tlsrec 25+s --tlsminor 1"
        ),
    },
    Strategy {
        id: "tspu",
        title: "ТСПУ (глубокая фрагментация)",
        subtitle: "Длинные цепочки разбиения из конфигураций сообщества 2026",
        args: concat!(
            "--auto-mode=o,s --tls-timeout 4 --proto=t,h",
            " --disorder 1 --split 1+s --disorder 3+s --split 6+s --oob 9+s",
            " --split 12+s --split 15+s --split 20+s --tlsrec 1+s --tlsrec 25+s",
            " --auto=t,r,s --auto-mode=o,s",
            " --split 1+s --oob 3+s --split 6+s --split 9+s --split 12+s --disoob 15+s --tlsrec 3+s",
            " --auto=t,s --auto-mode=o,s",
            " --oob 2+s --split 1+s --split 3+s --split 6+s --disoob 9+s"
        ),
    },
    Strategy {
        id: "tspu-fake",
        title: "ТСПУ + fake (максимум)",
        subtitle: "Fake-пакеты с чужим SNI (badsum + TTL) плюс длинные цепочки ТСПУ — для жёстких профилей фильтрации (нужен root)",
        args: concat!(
            "--auto-mode=o,s --tls-timeout 4 --proto=t,h",
            " --ttl 6 --fake 1+s --split 4+s --disorder 8+s --oob 12+s --tlsrec 1+s --tlsrec 3+s",
            " --auto=t,r,s --auto-mode=o,s",
            " --fake-sni www.microsoft.com --fake-tls-mod orig --fake 1+s --split 3+s --oob 6+s --disoob 9+s --tlsrec 1+s",
            " --auto=t,s --auto-mode=o,s",
            " --disorder 1 --split 1+s --split 3+s --split 6+s --oob 9+s --split 12+s --split 15+s --split 20+s --tlsrec 25+s --tlsminor 1"
        ),
    },
    Strategy {
        id: "tlsrec",
        title: "TLS-записи (разделение)",
        subtitle: "Дробление ClientHello на несколько TLS-записей внутри SNI",
        args: concat!(
            "--auto-mode=o,s --tls-timeout 4 --proto=t,h",
            " --tlsrec 1+s --tlsrec 3+s --split 1+s --oob 2+s",
            " --auto=t,r,s --auto-mode=o,s",
            " --tlsrec 1+s --split 1+s --disorder 3+s --split 6+s",
            " --auto=t,s --auto-mode=o,s",
            " --tlsrec 3+s --split 1+s --split 6+s --oob 9+s"
        ),
    },
    Strategy {
        id: "packets",
        title: "Мелкие пакеты (экспериментальная)",
        subtitle: "Отправка малыми сегментами — для DPI со склейкой пакетов",
        args: concat!(
            "--auto-mode=o,s --tls-timeout 4 --proto=t,h",
            " --buf-size 1500",
            " --split 1+s --oob 2+s --split 3+s --tlsrec 1+s",
            " --auto=t,r,s --auto-mode=o,s --buf-size 1500",
            " --disorder 1 --split 1+s --split 3+s --oob 6+s",
            " --auto=t,s --auto-mode=o,s --buf-size 1500",
            " --split 1+s --disoob 3+s --tlsrec 3+s"
        ),
    },
    Strategy {
        id: "soft",
        title: "Мягкая",
        subtitle: "Минимум вмешательства в трафик, максимальная совместимость",
        args: concat!(
            "--auto-mode=o,s --tls-timeout 4 --proto=t,h",
            " --split 1+s --disorder 3+s",
            " --auto=t,r,s --auto-mode=o,s",
            " --disorder 1 --tlsrec 1+s --split 1+s"
        ),
    },
    Strategy {
        id: "max",
        title: "Максимальная",
        subtitle: "Все методы сразу — если остальные стратегии не помогают",
        args: concat!(
            "--auto-mode=o,s --tls-timeout 4 --proto=t,h",
            " --split 1+s --oob 2+s --disorder 3+s --split 6+s --oob 9+s",
            " --disoob 12+s --tlsrec 1+s --tlsrec 3+s --tlsminor 1",
            " --auto=t,r,s --auto-mode=o,s",
            " --disorder 1 --split 1+s --split 3+s --oob 6+s --split 9+s",
            " --split 12+s --disoob 15+s --tlsrec 1+s --tlsrec 25+s",
            " --auto=t,s --auto-mode=o,s",
            " --split 1+s --oob 2+s --split 6+s --disorder 9+s --tlsrec 3+s"
        ),
    },
    Strategy {
        id: "custom",
        title: "Пользовательская",
        subtitle: "Свои аргументы для движка ByeDPI (в кавычках — значения с пробелами)",
        args: "",
    },
];

/// Ищет стратегию по идентификатору; неизвестный идентификатор → «Авто».
pub fn strategy(id: &str) -> &'static Strategy {
    CATALOG.iter().find(|s| s.id == id).unwrap_or(&CATALOG[0])
}

pub fn is_known_id(id: &str) -> bool {
    CATALOG.iter().any(|s| s.id == id)
}

/// Разбор строки аргументов с поддержкой одинарных и двойных кавычек:
/// `--hosts ':youtube.com googlevideo.com'` попадает в один аргумент.
///
/// Повторяет семантику RU_YOUT 0.0.x: кавычки снимаются, пустые токены
/// (`''`) не добавляются.
pub fn split_args(line: &str) -> Vec<String> {
    let mut result = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut has_token = false;

    for ch in line.chars() {
        if ch == '\'' && !in_double {
            in_single = !in_single;
            has_token = true;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            has_token = true;
            continue;
        }
        if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' {
            if in_single || in_double {
                current.push(ch);
            } else if has_token {
                if !current.is_empty() {
                    result.push(std::mem::take(&mut current));
                }
                current.clear();
                has_token = false;
            }
            continue;
        }
        current.push(ch);
        has_token = true;
    }
    if has_token && !current.is_empty() {
        result.push(current);
    }
    result
}

/// Итоговые аргументы движка: приёмники SOCKS+HTTP, порт, опции и пресет.
pub fn engine_args(proxy_port: u16, ipv4_only: bool, strategy_id: &str, custom: &str) -> Vec<String> {
    let preset = strategy(strategy_id);
    let line = if preset.id == "custom" {
        custom
    } else {
        preset.args
    };
    let mut args = vec![
        "-i".to_string(),
        "socks://127.0.0.1".to_string(),
        "-i".to_string(),
        "http://127.0.0.1".to_string(),
        "-p".to_string(),
        proxy_port.to_string(),
    ];
    if ipv4_only {
        // Только IPv4: частый рецепт для проблем с загрузкой видео,
        // когда часть трафика уходит по IPv6 мимо обхода.
        args.push("-X".to_string());
    }
    args.extend(split_args(line));
    // Диагностика должна видеть не только ошибки, но и resolve/connect/
    // desync/события TLS. Последний аргумент гарантирует, что пользовательский
    // пресет не может случайно отключить наблюдаемость (`-x 0`).
    args.push("-x".to_string());
    args.push("1".to_string());
    args
}

/// Стратегия использует fake-пакеты → движку нужны права root (raw-сокет).
pub fn uses_fake(args: &[String]) -> bool {
    args.iter().any(|a| a.starts_with("--fake") || a.starts_with("-f"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_respects_quotes() {
        assert_eq!(
            split_args("--hosts ':youtube.com googlevideo.com' --split 1+s"),
            vec![
                "--hosts".to_string(),
                ":youtube.com googlevideo.com".to_string(),
                "--split".to_string(),
                "1+s".to_string(),
            ]
        );
    }

    #[test]
    fn split_double_quotes_and_tabs() {
        assert_eq!(
            split_args("--fake-sni\t\"www.example.com\""),
            vec!["--fake-sni".to_string(), "www.example.com".to_string()]
        );
    }

    #[test]
    fn split_drops_empty_tokens() {
        assert_eq!(split_args("a '' b"), vec!["a".to_string(), "b".to_string()]);
    }

    #[test]
    fn split_keeps_spaces_inside_quotes() {
        assert_eq!(
            split_args("--hosts 'a b  c'"),
            vec!["--hosts".to_string(), "a b  c".to_string()]
        );
    }

    #[test]
    fn split_unbalanced_quote_keeps_rest() {
        // Незакрытая кавычка не должна ронять разбор.
        let parts = split_args("--x 'y z");
        assert_eq!(parts, vec!["--x".to_string(), "y z".to_string()]);
    }

    #[test]
    fn engine_args_base_and_ipv4() {
        let args = engine_args(2080, true, "auto", "");
        assert_eq!(&args[0..6], &["-i", "socks://127.0.0.1", "-i", "http://127.0.0.1", "-p", "2080"]);
        assert_eq!(args[6], "-X");
        assert!(args.contains(&"--split".to_string()));
        assert_eq!(&args[args.len() - 2..], &["-x", "1"]);
        let no_v6 = engine_args(1080, false, "soft", "");
        assert!(!no_v6.contains(&"-X".to_string()));
    }

    #[test]
    fn engine_args_custom_line() {
        let args = engine_args(2080, false, "custom", "--ttl 5 --fake 1+s");
        assert!(args.contains(&"--ttl".to_string()));
        assert!(args.contains(&"5".to_string()));
        assert!(uses_fake(&args));
    }

    #[test]
    fn fake_detection() {
        assert!(uses_fake(&engine_args(2080, true, "mts", "")));
        assert!(uses_fake(&engine_args(2080, true, "tspu-fake", "")));
        assert!(!uses_fake(&engine_args(2080, true, "tspu", "")));
        assert!(!uses_fake(&engine_args(2080, true, "auto", "")));
    }

    #[test]
    fn catalog_is_unique_and_complete() {
        let mut ids: Vec<&str> = CATALOG.iter().map(|s| s.id).collect();
        let before = ids.len();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), before, "дубликаты идентификаторов в каталоге");
        assert!(is_known_id("tspu-fake"));
        assert!(is_known_id("custom"));
        assert!(!is_known_id("нет-такой"));
        // У каждой стратегии, кроме пользовательской, непустые аргументы.
        for s in CATALOG.iter().filter(|s| s.id != "custom") {
            assert!(!s.args.is_empty(), "пустые аргументы у {}", s.id);
            assert!(s.title.len() > 3 && s.subtitle.len() > 3);
        }
    }

    #[test]
    fn presets_parse_into_tokens() {
        // Каждый пресет должен разбираться в валидные токены и содержать
        // только известные опции (защита от опечаток в каталоге).
        let known_prefixes = [
            "--auto-mode", "--tls-timeout", "--proto", "--disorder", "--split", "--oob",
            "--tlsrec", "--auto", "--disoob", "--hosts", "--ttl", "--fake",
            "--fake-sni", "--fake-tls-mod", "--tlsminor", "--buf-size",
        ];
        for s in CATALOG {
            for token in split_args(s.args) {
                // Значения после пробела («4», «1500», «t,h») — не опции.
                if !token.starts_with('-') {
                    continue;
                }
                let ok = known_prefixes.iter().any(|p| token.starts_with(p));
                assert!(ok, "неизвестная опция «{}» в стратегии {}", token, s.id);
            }
        }
    }
}
