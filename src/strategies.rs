//! Стратегии обхода DPI — каталог пресетов и сборка аргументов движка.
//!
//! Стандартный каталог содержит только бесплатные user-space методы:
//! `split` и `tlsrec`, а также их автоматический fallback. Fake/root,
//! OOB/disorder, `tlsminor` и `buf-size` доступны через «Пользовательская»,
//! но не объявляются универсальными или проверенными на российских
//! провайдерах пресетами. Реальная работоспособность всегда зависит от
//! сети; локальные parser/smoke-тесты её не доказывают.
//!
//! `--auto-mode=o,s` — имена режимов parser'а (`o` и `s`), а не числа 0–3:
//! это подтверждается `engine/byedpi/main.c` и smoke-тестом автопереподключения.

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
        subtitle: "Два консервативных набора split/TLS-record без fake и root",
        args: concat!(
            "--auto-mode=o,s --tls-timeout 4 --proto=t,h",
            " --split 1+s --tlsrec 1+s",
            " --auto=t,s --auto-mode=o,s",
            " --proto=t,h --split 1+s --split 3+s"
        ),
    },
    Strategy {
        id: "baseline",
        title: "Базовая (без root)",
        subtitle: "Только split + TLS-record; без автопереключения и fake",
        args: "--proto=t,h --split 1+s --tlsrec 1+s",
    },
    Strategy {
        id: "youtube",
        title: "YouTube",
        subtitle: "Тот же консервативный набор только для доменов YouTube",
        args: concat!(
            "--auto-mode=o,s --tls-timeout 4 --proto=t,h",
            " --hosts ':youtube.com youtube-nocookie.com googlevideo.com youtu.be ytimg.com ggpht.com youtubei.googleapis.com'",
            " --split 1+s --tlsrec 1+s",
            " --auto=t,s --auto-mode=o,s",
            " --proto=t,h --hosts ':youtube.com youtube-nocookie.com googlevideo.com youtu.be ytimg.com ggpht.com youtubei.googleapis.com'",
            " --split 1+s --split 3+s"
        ),
    },
    Strategy {
        id: "youtube-video",
        title: "YouTube Видео (googlevideo)",
        subtitle: "Split/TLS-record для googlevideo и API видеоплеера",
        args: concat!(
            "--auto-mode=o,s --tls-timeout 4 --proto=t,h",
            " --hosts ':googlevideo.com youtubei.googleapis.com'",
            " --split 1+s --tlsrec 1+s",
            " --auto=t,s --auto-mode=o,s",
            " --proto=t,h --hosts ':googlevideo.com youtubei.googleapis.com'",
            " --split 1+s --split 3+s"
        ),
    },
    Strategy {
        id: "tlsrec",
        title: "TLS-записи",
        subtitle: "Только разделение первого ClientHello на TLS-record",
        args: "--tls-timeout 4 --proto=t,h --tlsrec 1+s",
    },
    Strategy {
        id: "soft",
        title: "Мягкая",
        subtitle: "Только split после первого байта SNI; минимальное вмешательство",
        args: "--proto=t,h --split 1+s",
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
        assert!(uses_fake(&engine_args(2080, true, "custom", "--fake 1+s")));
        assert!(!uses_fake(&engine_args(2080, true, "auto", "")));
        assert!(!uses_fake(&engine_args(2080, true, "baseline", "")));
    }

    #[test]
    fn catalog_is_unique_and_complete() {
        let mut ids: Vec<&str> = CATALOG.iter().map(|s| s.id).collect();
        let before = ids.len();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), before, "дубликаты идентификаторов в каталоге");
        for removed in ["mts", "tspu", "tspu-fake", "packets", "max"] {
            assert!(!is_known_id(removed), "удалённый preset ещё доступен: {}", removed);
        }
        assert!(is_known_id("baseline"));
        assert!(is_known_id("custom"));
        assert!(!is_known_id("нет-такой"));
        // У каждой стратегии, кроме пользовательской, непустые аргументы.
        for s in CATALOG.iter().filter(|s| s.id != "custom") {
            assert!(!s.args.is_empty(), "пустые аргументы у {}", s.id);
            assert!(s.title.len() > 3 && s.subtitle.len() > 3);
        }
    }

    #[test]
    fn presets_parse_into_tokens_and_stay_root_free() {
        let known_prefixes = [
            "--auto-mode", "--tls-timeout", "--proto", "--split", "--tlsrec", "--auto",
            "--hosts",
        ];
        for s in CATALOG {
            for token in split_args(s.args) {
                if !token.starts_with('-') {
                    continue;
                }
                let ok = known_prefixes.iter().any(|p| token.starts_with(p));
                assert!(ok, "неизвестная опция «{}» в стратегии {}", token, s.id);
            }
            if s.id != "custom" {
                let args = split_args(s.args);
                assert!(!uses_fake(&args), "fake/root в стандартном preset {}", s.id);
                for option in ["--buf-size", "--oob", "--disoob", "--disorder", "--tlsminor"] {
                    assert!(!args.iter().any(|a| a == option),
                        "неподтверждённая опция {} в {}", option, s.id);
                }
            }
        }
    }

    #[test]
    fn baseline_is_the_minimal_combined_preset() {
        let preset = strategy("baseline");
        assert_eq!(preset.args, "--proto=t,h --split 1+s --tlsrec 1+s");
        assert!(!preset.args.contains("--auto"));
        assert!(!uses_fake(&split_args(preset.args)));
    }

    #[test]
    fn youtube_host_and_protocol_scope_survives_auto_fallback() {
        for id in ["youtube", "youtube-video"] {
            let args = split_args(strategy(id).args);
            // Опции поддерживают обе синтаксические формы: `--proto t,h`
            // и `--proto=t,h`. `--auto-mode` при этом не считается `--auto`.
            let count = |option: &str| {
                args.iter()
                    .filter(|a| {
                        a.as_str() == option
                            || a.as_str()
                                .strip_prefix(option)
                                .is_some_and(|rest| rest.starts_with('='))
                    })
                    .count()
            };
            let groups = count("--auto") + 1;
            assert_eq!(count("--hosts"), groups, "потерян --hosts в fallback {}", id);
            assert_eq!(count("--proto"), groups, "потерян --proto в fallback {}", id);
        }
    }
}
