# RU_YOUT Session Memory

**Goal: release RU_YOUT 0.1.3 fixing the user's post-0.1.2 report** («Порт 2093 уже занят (владелец неизвестен)» at every reconnect + «нет seq/ack (снифер пуст)» despite `bpf=1 euid=0` + TLS errors). **DONE — v0.1.3 PUBLISHED** (2026-12-23T21:00:42Z). Standing instruction: keep fixing bugs and releasing.

# Task
_What the user asked for, in their terms. Preserve active acceptance criteria and consequential scope decisions._

0.1.0 rewrite — DONE. 0.1.1 — DONE. 0.1.2 — DONE (BPF sniffer; shipped, but user still had: port2093 stuck «владелец неизвестен», relay :53 busy, sniffer empty, TLS fail). **0.1.3 — DONE (released)**: root causes fixed below. User reports diagnostics text + screenshot; they will likely send new `fake: sniffer: ifc=…` / `нет seq/ack (снифер: пакеты=…)` lines — interpret: `пакеты=0` → wrong/no interface; `пакеты>0 l2err≈все` → non-IPv4 frames; `ip4>0 свои=0` → SYN-ACK for the conn not seen; `свои>0` but no fake → look at rderr/other.

# User Constraints & Corrections
- std-only Rust (no external crates), macOS 11+ universal, tests + CI green before release — standing from 0.1.0.
- Release flow: merge PR to main first, then `gh workflow run release.yml release_tag=vX publish=true`. Do NOT pre-create the GitHub release (publish step POSTs /releases →422). Push tag only; cancel the tag-push's automatic non-publish run; then dispatch with publish=true.
- Work only on the current `arena/*` branch; push only there; reach main via PR.

# Workspace
- `/home/user/RU_YOUT` — repo, branch `arena/57e61a2f-ru-yout` (0.1.3 merged → main `b7ce10d`). Key files: `src/state.rs` (`free_engine_port` — blind-lsof → admin-script path), `src/diagnostics.rs` (item3 blind-owner hint), `engine/byedpi/desync.c` (`bpf_scan` all-ifaces+dedup+5s rescan, `bpf_flush` pre-connect, `sq_*` counters, enriched `нет seq/ack` log), `.github/workflows/{ci.yml,release.yml}` (single `macos-26-intel` leg), `.github/workflows/auto-rerun.yml` (hardened: rerun retries409/502 ×3 + full-rerun fallback; cap attempt≥8), `CHANGELOG.md`, `RELEASE_NOTES.md`, version ×5 = `0.1.3`.
- `/home/user/rust-toolchain/` — cargo1.100.1; re-bootstrap: fetch `bootstrap-tc` (now8 parts `tc-00..tc-07`) → `git archive origin/bootstrap-tc | tar -x -C /tmp/tcblobs` → `cat tc-0* > tc.full` → `tar -xzf tc.full -C /home/user/` → `mv /home/user/toolchain /home/user/rust-toolchain`.
- `/tmp/bpfstub/net/bpf.h` — linux compile stub (bpf_hdr, BIOCSBLEN/BIOCSETIF/BIOCGDLT/BIOCIMMEDIATE as plain hex, BPF_WORDALIGN, DLT_NULL/EN10MB/RAW) — recreate if wiped.
- `/home/user/RU_YOUT/.arena/session-memory.md` — this file (`.arena/` gets wiped between turns — `mkdir -p .arena` first).

# Actions Taken
- 0.1.0/0.1.1/0.1.2 cycles — DONE (PRs #2–#6 merged; v0.1.0/0.1.1/0.1.2 published).
- **0.1.3 diagnosis**: user's lsof-as-user sees NO sockets of root processes on macOS → `port_listener_pid()`=None → old `free_engine_port` returned Err BEFORE ever running the admin kill script (which runs lsof as root) → stale root engine held2093+53 forever. Sniffer: `bpf_open_all` was one-shot and attached only the FIRST AF_INET non-loopback iface, never flushed the buffer (SYN-ACK could drown in full buffer), and no counters existed to tell which failure mode occurred.
- Edits: desync.c (bpf_scan/dedup/rescan/log ifc+dlt, bpf_flush, sq_pkts/rderr/l2err/ip4/tcp/mine counters, log keeps substring `нет seq/ack` — diagnostics.rs greps it), state.rs restructure, diagnostics item3 text, version0.1.3 ×5, CHANGELOG, RELEASE_NOTES (typo IPv5→IPv4 fixed).
- `cargo test --offline` → **61/61**; gcc apple-path (`-D__APPLE__ -U__linux__ -U__gnu_linux__ -DFAKE_SUPPORT -I/tmp/bpfstub`) → **0 errors** (only pre-existing unused warnings); baseline `-D__APPLE__` run shows only known `send_fake` redefinition false positive.
- Committed `2afede1` + auto-rerun hardening commit → pushed → **PR #7** → CI: Linux green, macOS cancelled ×4 attempts (capacity) → attempt5 **GREEN** → **`gh pr merge 7 --merge` MERGED 2026-12-23T18:54:47Z** (main `b7ce10d`).
- Tag `v0.1.3` pushed (NO release created) → tag-push auto-run `51412295681` cancelled → dispatched `release.yml -f release_tag=v0.1.3 -f publish=true` → run **`51412461737`**: build cancelled ×7 attempts (capacity), manual `gh run rerun --failed` each round → **attempt8 SUCCESS** (Build + Publish) → **v0.1.3 published**.

# External Sources
- xnu bpf.h: `BIOCSBLEN _IOWR('B',102)`, `BIOCSETIF _IOW('B',108)`, `BIOCGDLT _IOR('B',106)`, `BIOCIMMEDIATE _IOW('B',112)`; `struct bpf_hdr`; `BPF_MAXBUFSIZE 0x80000`.
- xnu: incoming TCP not delivered to raw sockets (`raw` absent from tcp_input.c) — root cause of0.1.2.
- GitHub macOS capacity issue Dec-2026: cancelled ~15min,0 steps, retry-until-green is the accepted fix; pools oscillate warm/cold within hours (warm windows: PR run attempt5, release attempt8).

# Errors & Dead Ends
- **Do NOT pre-create GitHub release before dispatch** → publish422. **Do NOT skip the tag** (dispatch needs valid ref).
- **User-context lsof is blind to root sockets on macOS** — never early-return on None; go to admin script (root lsof sees all).
- `gh run rerun --failed` can transiently fail right at run completion (409/502) — auto-rerun now retries ×3 then falls back to full rerun (merged to main in PR #7).
- Sandbox blocks `release-assets.githubusercontent.com` (EOF) — get SHA256s from release body; `gh run view --log-failed` also EOFs (results-receiver blocked) — use annotations API.
- Capacity: labels/matrix don't help; single `macos-26-intel` leg + rerun loop. Manual rerun cmd: `gh run rerun <id> --failed` (fallback plain rerun); attempt via `gh api .../runs/<id> --jq .run_attempt`.
- Prior-session landmines (still valid): `TCP_CONNECTION_INFO` no seq fields; probe deleted — don't restore; branch-protection API 403 = visibility only; bash `sleep45` typo busy-polls; `gh run view --json runAttempt` invalid → use gh api; toolchain/bootstrap-tc recipe above; diagnostics grep `нет seq/ack` must stay in engine log line; `t.find('static ssize_t send_fake')` matches Linux copy first in checks.

# Key Results
- **v0.1.3 RELEASED**: tag `v0.1.3` = main `b7ce10d0f580a4e1be9064cc7cb3bbd33d5adc40`; run `51412461737` attempt8 (macos-26-intel); published 2026-12-23T21:00:42Z; **dmg SHA256 `af3841bf67dffc08a0a0b0eae951eec7b8d0cb7f7f6b43c3f7b7807884476cb1`**, **zip SHA256 `aeac5172d4291ad973f43b5765832e4a8214dc229111f3a8f59b375c84c38f68`**; assets `RU_YOUT-0.1.3-macos-universal.{dmg,zip}` + `.sha256`.
- PR #7 merged; PRs #2–#7 all merged. Tests **61/61**; apple gcc **0 errors**.
- **0.1.3 shipped code**: `bpf_scan()` (all AF_INET non-loopback ifaces, dedup by name, rescan every5s, logs `fake: sniffer: ifc=%s dlt=%u fd=%d`), `bpf_flush()` before connect, counters logged as `fake: нет seq/ack (снифер: пакеты=%u rderr=%u l2err=%u ip4=%u tcp=%u свои=%u), fake пропущен`, init line adds `buf=%zu`; `free_engine_port`: visible+engine → signal (free→Ok / not-free→Err desc2) / stop-fail→admin; visible+foreign-comm → Err no-prompt; comm-empty or pid-None → **admin kill-only script** (root lsof identifies+kills stale engine, also frees :53 same process); diagnostics item3 None → «владелец не виден из пользовательского контекста — вероятно, это root-движок: выключите и включите снова».
- **Toolchain**: `export PATH=/home/user/rust-toolchain/bin:$PATH && cargo test --offline`.
- **Release flow (canonical)**: PR merge → `git tag vX origin/main && git push origin vX` → cancel tag-push auto-run → `gh workflow run release.yml -f release_tag=vX -f publish=true` → watch `gh api .../runs/<id>` (rerun `--failed` until green) → SHA256s from release body.
- Strategies/architecture (0.1.0+): prologue `--auto-mode=o,s --tls-timeout4 --proto=t,h`; `uses_fake()` `--fake`/`-f`; root iff `admin::needs_root`; USER_PID `/tmp/ru_yout_engine_user.pid`, ROOT_PID `/tmp/ru_yout_engine.pid`; markers RU_YOUT_READY/STOP_FAILED/PORT_BUSY/ENGINE_FAILED; WKWebView bridge `RU_YOUTBridge`, NSTimer0.05; lock `temp_dir()/ru_yout_app.lock`, bundle `com.alexxxmay.ru-yout`; diagnostics9 points in `src/diagnostics.rs`.
