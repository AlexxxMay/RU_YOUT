//! Минимальный JSON без внешних зависимостей.
//!
//! Нужен для настроек и обмена сообщениями с интерфейсом (WKWebView).
//! Поддерживает полный синтаксис JSON, но намеренно прост в реализации:
//! приложение не загружает данные извне, поэтому объёмы малы.

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub fn obj() -> Json {
        Json::Obj(Vec::new())
    }

    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Json::Num(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        self.as_f64().and_then(|n| {
            if n.fract() == 0.0 && n >= 0.0 && n <= u64::MAX as f64 {
                Some(n as u64)
            } else {
                None
            }
        })
    }

    pub fn set(&mut self, key: &str, value: Json) {
        if let Json::Obj(entries) = self {
            for entry in entries.iter_mut() {
                if entry.0 == key {
                    entry.1 = value;
                    return;
                }
            }
            entries.push((key.to_string(), value));
        }
    }

    pub fn to_string(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut String) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(true) => out.push_str("true"),
            Json::Bool(false) => out.push_str("false"),
            Json::Num(n) => {
                if n.fract() == 0.0 && n.abs() <= 9_007_199_254_740_992.0 {
                    out.push_str(&(*n as i64).to_string());
                } else {
                    out.push_str(&n.to_string());
                }
            }
            Json::Str(s) => write_escaped(s, out),
            Json::Arr(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write(out);
                }
                out.push(']');
            }
            Json::Obj(entries) => {
                out.push('{');
                for (i, (k, v)) in entries.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_escaped(k, out);
                    out.push(':');
                    v.write(out);
                }
                out.push('}');
            }
        }
    }

    pub fn parse(input: &str) -> Result<Json, String> {
        let bytes: Vec<char> = input.chars().collect();
        let mut pos = 0usize;
        let value = parse_value(&bytes, &mut pos)?;
        skip_ws(&bytes, &mut pos);
        if pos != bytes.len() {
            return Err(format!("лишние символы в позиции {}", pos));
        }
        Ok(value)
    }
}

fn write_escaped(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn skip_ws(chars: &[char], pos: &mut usize) {
    while *pos < chars.len() && matches!(chars[*pos], ' ' | '\t' | '\n' | '\r') {
        *pos += 1;
    }
}

fn parse_value(chars: &[char], pos: &mut usize) -> Result<Json, String> {
    skip_ws(chars, pos);
    let ch = *chars.get(*pos).ok_or("неожиданный конец ввода")?;
    match ch {
        '{' => parse_object(chars, pos),
        '[' => parse_array(chars, pos),
        '"' => Ok(Json::Str(parse_string(chars, pos)?)),
        't' => expect_literal(chars, pos, "true").map(|_| Json::Bool(true)),
        'f' => expect_literal(chars, pos, "false").map(|_| Json::Bool(false)),
        'n' => expect_literal(chars, pos, "null").map(|_| Json::Null),
        '-' | '0'..='9' => parse_number(chars, pos),
        other => Err(format!("неожиданный символ '{}'", other)),
    }
}

fn expect_literal(chars: &[char], pos: &mut usize, literal: &str) -> Result<(), String> {
    for expected in literal.chars() {
        if chars.get(*pos) != Some(&expected) {
            return Err(format!("ожидалось «{}»", literal));
        }
        *pos += 1;
    }
    Ok(())
}

fn parse_number(chars: &[char], pos: &mut usize) -> Result<Json, String> {
    let start = *pos;
    if chars.get(*pos) == Some(&'-') {
        *pos += 1;
    }
    while matches!(chars.get(*pos), Some(c) if c.is_ascii_digit()) {
        *pos += 1;
    }
    if chars.get(*pos) == Some(&'.') {
        *pos += 1;
        while matches!(chars.get(*pos), Some(c) if c.is_ascii_digit()) {
            *pos += 1;
        }
    }
    if matches!(chars.get(*pos), Some('e') | Some('E')) {
        *pos += 1;
        if matches!(chars.get(*pos), Some('+') | Some('-')) {
            *pos += 1;
        }
        while matches!(chars.get(*pos), Some(c) if c.is_ascii_digit()) {
            *pos += 1;
        }
    }
    let text: String = chars[start..*pos].iter().collect();
    text.parse::<f64>()
        .map(Json::Num)
        .map_err(|_| format!("некорректное число «{}»", text))
}

fn parse_string(chars: &[char], pos: &mut usize) -> Result<String, String> {
    if chars.get(*pos) != Some(&'"') {
        return Err("ожидалась строка".to_string());
    }
    *pos += 1;
    let mut out = String::new();
    loop {
        let ch = *chars.get(*pos).ok_or("незакрытая строка")?;
        *pos += 1;
        match ch {
            '"' => return Ok(out),
            '\\' => {
                let esc = *chars.get(*pos).ok_or("незакрытая escape-последовательность")?;
                *pos += 1;
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'b' => out.push('\u{0008}'),
                    'f' => out.push('\u{000c}'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => {
                        let hex: String = chars
                            .get(*pos..*pos + 4)
                            .ok_or("неполный \\u-escape")?
                            .iter()
                            .collect();
                        *pos += 4;
                        let code = u32::from_str_radix(&hex, 16)
                            .map_err(|_| "некорректный \\u-escape".to_string())?;
                        // Пары суррогатов: склеиваем в один символ.
                        if (0xD800..0xDC00).contains(&code)
                            && chars.get(*pos) == Some(&'\\')
                            && chars.get(*pos + 1) == Some(&'u')
                        {
                            let hex2: String = chars
                                .get(*pos + 2..*pos + 6)
                                .ok_or("неполный \\u-escape пары")?
                                .iter()
                                .collect();
                            if let Ok(low) = u32::from_str_radix(&hex2, 16) {
                                if (0xDC00..0xE000).contains(&low) {
                                    *pos += 6;
                                    let combined = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                                    out.push(
                                        char::from_u32(combined)
                                            .ok_or("недопустимый символ в \\u-escape")?,
                                    );
                                    continue;
                                }
                            }
                        }
                        out.push(
                            char::from_u32(code)
                                .ok_or("недопустимый символ в \\u-escape")?,
                        );
                    }
                    other => return Err(format!("неизвестный escape '\\{}'", other)),
                }
            }
            c => out.push(c),
        }
    }
}

fn parse_array(chars: &[char], pos: &mut usize) -> Result<Json, String> {
    *pos += 1; // '['
    let mut items = Vec::new();
    skip_ws(chars, pos);
    if chars.get(*pos) == Some(&']') {
        *pos += 1;
        return Ok(Json::Arr(items));
    }
    loop {
        items.push(parse_value(chars, pos)?);
        skip_ws(chars, pos);
        match chars.get(*pos) {
            Some(',') => *pos += 1,
            Some(']') => {
                *pos += 1;
                return Ok(Json::Arr(items));
            }
            _ => return Err("ожидалась ',' или ']' в массиве".to_string()),
        }
    }
}

fn parse_object(chars: &[char], pos: &mut usize) -> Result<Json, String> {
    *pos += 1; // '{'
    let mut entries = Vec::new();
    skip_ws(chars, pos);
    if chars.get(*pos) == Some(&'}') {
        *pos += 1;
        return Ok(Json::Obj(entries));
    }
    loop {
        skip_ws(chars, pos);
        let key = parse_string(chars, pos)?;
        skip_ws(chars, pos);
        if chars.get(*pos) != Some(&':') {
            return Err("ожидалась ':' в объекте".to_string());
        }
        *pos += 1;
        let value = parse_value(chars, pos)?;
        entries.push((key, value));
        skip_ws(chars, pos);
        match chars.get(*pos) {
            Some(',') => *pos += 1,
            Some('}') => {
                *pos += 1;
                return Ok(Json::Obj(entries));
            }
            _ => return Err("ожидалась ',' или '}' в объекте".to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_object() {
        let src = r#"{"a":"строка","b":42,"c":true,"d":null,"e":[1,2.5,"x"],"f":{"g":"в"}}"#;
        let parsed = Json::parse(src).unwrap();
        assert_eq!(parsed.to_string(), src);
    }

    #[test]
    fn escapes() {
        let value = Json::Str("кавычки \" слэш \\ таб\t".into());
        let text = value.to_string();
        assert_eq!(Json::parse(&text).unwrap(), value);
    }

    #[test]
    fn rejects_trailing_garbage() {
        assert!(Json::parse("{} x").is_err());
        assert!(Json::parse("").is_err());
        assert!(Json::parse("{\"a\":}").is_err());
    }

    #[test]
    fn unicode_escape_with_pair() {
        let parsed = Json::parse(r#""😀""#).unwrap();
        assert_eq!(parsed, Json::Str("😀".into()));
    }

    #[test]
    fn set_overwrites_and_appends() {
        let mut value = Json::obj();
        value.set("x", Json::Num(1.0));
        value.set("y", Json::Bool(true));
        value.set("x", Json::Num(2.0));
        assert_eq!(value.get("x"), Some(&Json::Num(2.0)));
        assert_eq!(value.get("y"), Some(&Json::Bool(true)));
    }
}
