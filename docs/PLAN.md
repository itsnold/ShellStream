# ShellStream Roadmap

## Shipped in v2.0

- Clean repo structure: `loader/`, `builder/`, `server/`, `tests/`, `docs/`.
- Fixed all v1 defects:
  - `PORT` compile error; `CSE.cpp` never executed the shellcode.
  - Advanced CFO variant re-ran shellcode in a 10-iteration / infinite loop.
  - RWX allocations replaced with RW → RX (`PAGE_EXECUTE_READ`) + cache flush.
  - WinHTTP handle leaks on every retry, buffer corruption across retries,
    unchecked responses, missing status checks and timeouts.
  - Real compile-time string/key obfuscation instead of `rand()`-based
    "opaque predicates" that compilers eliminated.
- Configurable builder: CLI + local web UI (stdlib only, no pip dependencies).
- Encrypted SSP1 payload container with AES-256-CBC (BCrypt in loader),
  XOR/none fallback, CRC32 integrity check, random per-build keys.
- Embedded loader config via generated C++ header; wide strings and key encoded
  with a random per-build XOR key and decoded at runtime.
- Three execution modes: direct self call, local thread, remote spawn injection.
- Retry/backoff configuration (infinite by default, retry delay, max attempts).
- Optional custom HTTP header for access control (loader + server + builder).
- Minimal payload server that only serves the encrypted blob, returns 404 for
  everything else, and logs requests.
- Tests: FIPS/NIST AES vectors, SSP1 container tests, config codegen roundtrip,
  MinGW cross-compile test, server auth tests, web API build tests.
- CMake manual build path and MinGW/MSVC compiler support in the builder.

## v2.1 — next up

### Builder / UX
- Save/load build profiles (`profile.json`) in CLI and web UI; recent-build list.
- Stream build logs to the web UI (SSE) and show compile spinner/elapsed time.
- Input detection: raw shellcode vs PE/ELF; optional Donut/sRDI integration to
  convert managed PE / DLLs to shellcode when those tools are available.
- Raw payload preview/inspect action in the web UI.
- Reproducible Docker image for cross-compiles (`x86_64-w64-mingw32-g++`).
- Windows CI job compiling with MSVC and MinGW; ARM64 target flags.

### Transport / crypto
- HTTPS certificate pinning (SHA-256 SPKI or cert thumbprint) in WinHTTP.
- Authenticated encryption: AES-256-GCM or AES-CBC + HMAC-SHA256 instead of
  CRC32-only integrity; per-build nonce.
- Optional public-key envelope (X25519/RSA-OAEP) so the server or operator can
  re-encrypt for an agent without leaving a shared static key in the loader.
- Multiple fallback endpoints / round-robin staging URLs in config.
- Chunked or ranged download support and optional LZ4/zlib payload compression.
- Configurable HTTP method (GET/POST), query-string tokens, and proxy behavior.

### Execution / loader
- Additional execution options: process hollowing, APC injection, thread
  hijacking, DLL side-loading, and exported DLL entrypoint mode for loaders that
  must be loaded as a DLL.
- Optional multi-stage chaining: small stager fetches a second-stage loader or
  payload; support `stager -> payload` roles.
- Sleep/syscall/ETW/AMSI hardening as opt-in build modules with separate small
  implementation files, so the default loader stays minimal and auditable.
- Compiler obfuscation profiles (LLVM obfuscator flags, LTO/size options) as an
  optional `--obfuscate` pipeline; keep default build deterministic.
- PE metadata options: icon, version resources, output filename, subsystem
  (GUI/console), signing hook.
- Optional persistence-free re-fetch loop / self-update mode.

### Server
- Per-agent tokens or one-time tokens with expiry, generated at build time.
- Built-in TLS (`--cert`, `--key`) or documented reverse-proxy setup.
- JSON access logs, rate limiting, max-request counters, `--once` mode.
- ETag/HEAD support and range requests for large payloads.
- Built-in "build and serve" command that starts the server after a CLI build.

### Quality / testing
- C++ unit tests for SSP1 decryption (including BCrypt path) run on Windows CI.
- End-to-end VM test harness: serve payload, execute loader in Wine/Windows VM,
  verify a benign shellcode callback (e.g. writes a marker file).
- Fuzz SSP1 header parser (loader + Python inspect) with malformed inputs.
- Performance: benchmark pure-Python AES fallback vs optional `cryptography`;
  consider bundled tiny AES implementation via ctypes/wasm if fallback matters.

## v3 — longer term

- Plugin/module system for execution, crypto, transport and post-exec modules.
- Remote profile updates fetched over the same authenticated channel.
- Multi-target build matrix from a single profile (x64/x86/ARM64).
- Full GUI desktop wrapper (Tauri/Electron) if web UI is not enough; keep the
  stdlib web UI as the default zero-dependency option.

## Out of scope

- Shellcode generation itself (use Havoc, Donut, msfvenom, Sliver, etc.).
- Credential harvesting, destructive payloads, or anything outside authorized
  red-team / lab / CTF testing.
