#!/usr/bin/env python3
"""Проверить каждый preset каталога настоящим parser'ом ByeDPI.

Rust-тесты проверяют структуру каталога, а этот скрипт дополнительно передаёт
аргументы в `getopt_long`. `--help` завершает процесс сразу после разбора
опций, поэтому не нужны root, listening socket или внешняя сеть.

usage: python3 scripts/check_strategy_presets.py [путь-к-ciadpi]
"""

from __future__ import annotations

import json
import re
import shlex
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CATALOG_SOURCE = ROOT / "src" / "strategies.rs"


def _rust_string(value: str) -> str:
    """Decode the ordinary string literals used by the catalog.

    Fail loudly on an unfamiliar Rust escape instead of validating different
    arguments from the ones the application will actually pass.
    """
    try:
        return json.loads('"' + value + '"')
    except (ValueError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"unsupported Rust string literal: {value!r}") from exc


def read_catalog(source: str) -> list[tuple[str, str]]:
    marker = "pub const CATALOG: &[Strategy] = &["
    if marker not in source:
        raise RuntimeError("CATALOG marker not found")
    block = source.split(marker, 1)[1].split("/// Ищет стратегию", 1)[0]
    result: list[tuple[str, str]] = []
    for match in re.finditer(r"Strategy\s*\{(.*?)\n\s*\}", block, re.S):
        entry = match.group(1)
        identifier = re.search(r'\bid:\s*"([^"]+)"', entry)
        if not identifier:
            raise RuntimeError("strategy without id")
        concat = re.search(r"args:\s*concat!\((.*?)\)\s*,", entry, re.S)
        if concat:
            literals = re.findall(r'"((?:\\.|[^"\\])*)"', concat.group(1))
            args = "".join(_rust_string(value) for value in literals)
        else:
            single = re.search(r'args:\s*"((?:\\.|[^"\\])*)"', entry)
            if not single:
                raise RuntimeError(f"strategy {identifier.group(1)} has no args")
            args = _rust_string(single.group(1))
        result.append((identifier.group(1), args))
    if not result:
        raise RuntimeError("catalog is empty or has an unsupported layout")
    identifiers = [identifier for identifier, _ in result]
    if len(identifiers) != len(set(identifiers)):
        raise RuntimeError("duplicate strategy id")
    return result


def main() -> int:
    engine = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "engine" / "byedpi" / "ciadpi"
    if not engine.is_file():
        print(f"engine not found: {engine}", file=sys.stderr)
        return 2
    catalog = read_catalog(CATALOG_SOURCE.read_text(encoding="utf-8"))
    failed = False
    for identifier, args in catalog:
        try:
            tokens = shlex.split(args, posix=True)
        except ValueError as exc:
            print(f"{identifier}: argument quoting: {exc}", file=sys.stderr)
            failed = True
            continue
        # Parsing stops at --help; invalid values before it still return nonzero.
        completed = subprocess.run(
            [str(engine), *tokens, "--help"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if completed.returncode == 0:
            print(f"OK   {identifier}")
        else:
            failed = True
            print(f"FAIL {identifier} (exit {completed.returncode})", file=sys.stderr)
            output = (completed.stdout + completed.stderr).strip()
            if output:
                print(output[-2000:], file=sys.stderr)
    print(f"Checked {len(catalog)} strategy presets")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
