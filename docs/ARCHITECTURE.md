# ShellStream Architecture

## Overview

ShellStream is split into four independent parts:

```
┌──────────────────────────┐
│  builder (CLI / web UI)  │
│                          │
│  1. pack SSP1 payload    │──────────► dist/payload.bin  (encrypted)
│  2. generate config hdr  │
│  3. compile loader.exe   │──────────► dist/loader.exe   (config embedded)
└──────────────────────────┘

┌──────────────────────────┐
│  server/serve.py         │
│  serves payload.bin only │── HTTP(S) ──► loader.exe on target
└──────────────────────────┘
```

At runtime the loader:

```
WinMain
  └─ load_config()                  decode embedded config from ssgen namespace
  └─ http::fetch_payload()          WinHTTP GET, retries, optional custom header
  └─ crypto::decrypt_payload()      SSP1 parse → decrypt → CRC32 verify
  └─ execute::run_payload()         RW alloc → copy → RX → run
        ├─ Self    direct call in loader process
        ├─ Thread  CreateThread + WaitForSingleObject
        └─ Spawn   CreateProcessW(CREATE_SUSPENDED) → remote inject → CreateRemoteThread
```

Exit codes from `loader/src/main.cpp`:

| Code | Meaning |
| ---- | ------- |
| 0 | Shellcode executed and returned successfully |
| 1 | Incomplete configuration |
| 2 | Download failed (or max attempts reached) |
| 3 | Decryption / CRC verification failed |
| 4 | Execution method failed |

Compile with `--debug` (`SS_DEBUG`) to send diagnostics to `OutputDebugStringW`
(visible with DebugView / WinDbg).

## Repository layout

```
loader/
  include/          config.h, crypto.h, http.h, execute.h, util.h
  src/              main.cpp, config.cpp, crypto.cpp, http.cpp, execute.cpp, util.cpp
builder/
  pyproject.toml
  shellstream/
    cli.py          argparse CLI (build / web / serve / inspect)
    builder.py      build pipeline orchestration
    compiler.py     MinGW-w64 + MSVC detection and parallel compilation
    crypto.py       SSP1 container + pure-Python AES-256-CBC (optional cryptography accel)
    codegen.py      config_generated.h emitter with XOR-obfuscated wide strings
    model.py        BuildConfig validation and secret redaction
    payload_server.py HTTP payload server with optional required header
    webui.py        stdlib local web UI + JSON build API
server/serve.py     standalone launcher for payload_server
tests/              unittest suite (crypto vectors, codegen, build, server, web API)
docs/               architecture and roadmap
shellstream.py      repo-local launcher (no install needed)
CMakeLists.txt      manual loader build
```

## Payload format (SSP1)

All integers are little-endian.

| Offset | Size | Field |
| ------ | ---- | ----- |
| 0 | 4 | magic `SSP1` |
| 4 | 1 | algorithm: `0` none, `1` XOR, `2` AES-256-CBC |
| 5 | 3 | reserved (zero) |
| 8 | 4 | plaintext shellcode size (uint32) |
| 12 | 4 | plaintext CRC32 (uint32) |
| 16 | 16 | IV (zeroed for none/XOR) |
| 32 | n | ciphertext |

- AES-256-CBC ciphertext is zero-padded to a 16-byte block multiple; the header's
  plaintext size is used to trim the padding after `BCryptDecrypt`.
- XOR uses a repeating key.
- After decryption the loader verifies the plaintext CRC32 before executing.
- Maximum accepted payload size is 64 MiB.

## Configuration generation

The builder never uses runtime config files or command-line arguments for the
loader. Instead it emits `config_generated.h` into a temporary build directory:

```cpp
namespace ssgen {
inline constexpr uint8_t kStrKey = 0x..;
inline constexpr uint16_t kPort = 8080;
inline constexpr bool kHttps = false;
inline constexpr uint8_t kEncryptionAlgo = 2;
inline constexpr uint8_t kExecMethod = 1;
inline constexpr uint32_t kRetryDelayMs = 5000;
inline constexpr uint32_t kMaxAttempts = 0;
inline constexpr wchar_t kHost[] = { /* UTF-16 units XOR kStrKey */ };
inline constexpr uint32_t kHostLen = ...;
// path, user agent, header name/value, target process
inline constexpr uint8_t kKeyEnc[] = { /* key bytes XOR kStrKey */ };
inline constexpr uint32_t kKeyLen = 32;
}
```

`loader/src/config.cpp` includes the generated header when present via
`__has_include` and decodes values at runtime. Without it, a placeholder default
configuration is used so the loader still builds with plain CMake.

This removes plaintext host/path/header/key strings from the compiled binary
(useful against trivial string-based IOCs), but the key is still recoverable
from the binary — it is obfuscation, not cryptographic key protection. The
payload container protects staged shellcode in transit/storage; use HTTPS and a
required request header for access control.

## Builder pipeline

1. Validate `shellcode` size (1 byte .. 64 MiB) and `BuildConfig`.
2. If no key was supplied, generate one (`secrets.token_bytes`: 32 bytes for
   AES-256, 16 bytes for XOR).
3. Pack the SSP1 container.
4. Generate `config_generated.h`.
5. Compile the loader:
   - MinGW: compile each `loader/src/*.cpp` in parallel to `.o` files, then link
     `-mwindows -static -s -lwinhttp -lbcrypt`.
   - MSVC: `cl /MP /MT /O2 ... /link winhttp.lib bcrypt.lib /SUBSYSTEM:WINDOWS`;
     if `cl` is not on PATH, `vswhere.exe` locates `vcvars64.bat` and the build
     runs inside a temporary batch file.
6. Copy `loader.exe`, `payload.bin` and a redacted `build.json` (no key, no
   header value) into the output directory.

`--no-compile` skips step 5 and writes `generated/config_generated.h` (which
does contain the key) alongside `payload.bin` for manual builds.

## Loader modules

- `config.cpp` — decode generated config or return placeholder defaults.
- `http.cpp` — RAII WinHTTP handles, configurable timeouts, status check (200),
  64 MiB cap, incremental reads using the received byte count, retry loop with
  a fresh buffer each attempt. Supports HTTP/HTTPS and one custom header.
- `crypto.cpp` — SSP1 header parse, algorithm check against configured enum,
  constant-size validation, BCrypt AES-256-CBC decrypt, CRC32 verify, secure
  wipe on failure.
- `execute.cpp` — allocate RW, copy payload, `VirtualProtect` to RX
  (`PAGE_EXECUTE_READ`, no RWX), `FlushInstructionCache`, then run via self call,
  local thread, or remote process injection into a suspended target. Self and
  thread modes keep the loader process alive (`Sleep(INFINITE)`) after the
  shellcode entry returns, so worker threads spawned by the payload survive;
  spawn mode waits on the injected remote thread while the target stays alive.
- `util.cpp` — wide string decode, CRC32, `SecureZeroMemory` helper, optional
  debug logging.
- `main.cpp` — orchestrates fetch → decrypt → execute and wipes staged buffer
  and key before execution.

## Web UI API

`python3 shellstream.py web` starts a local `ThreadingHTTPServer` on
`127.0.0.1:5000` by default.

- `GET /` — embedded single-page builder UI.
- `POST /api/build` — JSON body:
  - `shellcode_b64` (required)
  - `host`, `port`, `path`, `https`, `user_agent`,
    `header_name`, `header_value`, `encryption`, `key`, `method`,
    `target_process`, `retry_delay` (seconds), `max_attempts`, `compiler`
  - returns `{ok, id, files, logs, manifest, serve_command}` on success or
    `{ok: false, error, logs}`.
- `GET /download/<id>/<file>` — serves only `loader.exe`, `payload.bin`,
  `build.json` for a valid build id.

Request size is capped at 96 MiB (64 MiB shellcode base64-encoded plus JSON
overhead). Builds are stored under `--builds-dir` (default
`<tmp>/shellstream-web-builds`).

## Payload server

`server/serve.py` (or `shellstream serve`) holds the encrypted payload in memory
and serves it only on the configured route (query string ignored):

- `404` for any other path, non-GET/HEAD, or header mismatch.
- Optional `--header "Name: Value"` check uses `hmac.compare_digest`.
- Logs timestamp, client IP, method/path, status, bytes, User-Agent; `--quiet`
  disables logging.
- Does not serve `loader.exe`, `build.json`, or directory listings.

## Extension points

- **New encryption**: add enum value in `loader/include/config.h`, branch in
  `loader/src/crypto.cpp`, id/name in `builder/shellstream/crypto.py`
  (`ALGORITHM_IDS`), and CLI/web choices.
- **New execution method**: add enum in `config.h`, function in
  `loader/src/execute.cpp`, id in `builder/shellstream/model.py` (`METHOD_IDS`),
  and CLI/web choices.
- **TLS pinning / custom headers**: extend `LoaderConfig` + `http.cpp` and the
  generated header fields in `codegen.py`.
- **Additional payload formats**: validate/convert in `builder.py` before
  `pack_payload` (e.g. detecting PE input and running a converter).
