# ReflectHook

**See and edit the encrypted traffic of Windows apps in real time, across 19 TLS & QUIC engines. No proxy. No certificates. No pinning to bypass.**

*Inspired by Echo Mirage.*

ReflectHook injects into a running Windows process and hooks the exact point just before encryption or just after decryption. You see every request and response as the app itself sees it, hold them, change them, drop them, or let them through, and the app never knows the difference.

- **Edit live, including edits that change the length.** Hold a message, rewrite it in a hex/ASCII or decoded view, and forward it. Lengths and framing are fixed up for you: `Content-Length`, HTTP/2 and gRPC frames, WebSocket masks.
- **Nothing to set up on the target.** No system proxy, no installed root certificate, no certificate-pinning bypass. Hooking happens inside the process, after the app has finished its own TLS.
- **Modern protocols, decoded.** HTTP/1.1, HTTP/2, HTTP/3 over QUIC, WebSocket, WebTransport, gRPC and protobuf, plus DTLS and STARTTLS.
- **Always-on recording to Wireshark.** Everything you see is also recorded as decrypted plaintext in a `.pcapng` you can export at any time.

## What it supports

**12 TLS libraries:** OpenSSL, BoringSSL, LibreSSL, rustls, Go `crypto/tls`, NSS, GnuTLS, mbedTLS, wolfSSL, and on the JVM JSSE, Conscrypt and BouncyCastle.

**7 QUIC stacks:** Chromium QUIC, quic-go, quinn/rustls, ngtcp2, neqo, lsquic and OpenSSL's native QUIC.

These cover most software built on them, including Electron and CEF apps, Node.js, Firefox, curl/libcurl, Python (`requests`, `aiohttp`, `httpx`), Go and Rust programs, Netty, uWebSockets, Boost.Asio and Java applications.

Many of these are linked into the application statically, with no exported symbols to hook. ReflectHook finds them by build-specific signatures, which a daily pipeline keeps up to date (see [Keeping signatures current](#keeping-signatures-current)).

### Limitations

- **64-bit Windows and 64-bit processes only.** 32-bit processes are not supported.

## Quick start

1. Download the latest zip from [Releases](../../releases) and unzip it. Keep the files together: `reflecthook.exe`, `hookcore.dll` and `reflecthook-agent.jar`.
2. Run `reflecthook.exe`. Run it as administrator if you want to hook elevated processes.
3. In **Settings**, either:
   - **Inject** into a running process (type its name or PID, or browse the list), or
   - **Launch & Intercept** to start a program and inject the moment it appears. This beats injecting by hand to an app's first connections far more reliably.
4. Open the **Connections** tab to watch traffic. Add a rule in **Rules** (match by host, port, process, SNI, source or content) to **hold** traffic in the **Intercept** tab, where you can edit and then Forward or Drop it.
5. Click **Export .pcapng** in Connections at any time to save everything recorded so far for Wireshark.

> **Antivirus warnings.** ReflectHook injects a DLL into other processes, which is exactly what malware does, so Windows Defender, SmartScreen and other scanners may flag it. Every release is built from this repository by GitHub Actions, and the zip's SHA-256 is published next to it, so you can verify it and build it yourself. Alternatively whitelist the executable in your antivirus.

### Optional proxy mode

ReflectHook also contains an optional local TLS-intercepting proxy with its own CA, for tools you would rather point at a proxy than inject into. In-process hooking, the main mode, needs none of it.

## Exporting to Wireshark

ReflectHook records everything it shows into a temporary `.pcapng` and keeps it up to date while it runs. The **Export .pcapng** button saves a copy and recording continues.

- **The file holds decrypted plaintext**, wrapped in synthetic TCP/UDP packets that carry the connection's real addresses. Wireshark decodes HTTP, SMTP, DNS, WebSocket and so on directly, with no TLS keys involved.
- **Every process is its own capture interface**, named `app.exe (pid 1234)`.
- **TLS ports are shown as their plaintext equivalents** (443→80, 993→143 and so on) so Wireshark picks the right decoder. The real port is in each packet's comment. Switch this off with the **443→80** checkbox if you prefer to use "Decode As".
- **Edited messages** carry the original bytes in the packet comment. Find them with the filter `frame.comment contains "EDITED"`.
- It is a reconstruction, not a wire capture: there are no real handshakes, retransmissions or timings.
- **The recording contains secrets** (passwords, tokens). It lives in `%LOCALAPPDATA%\ReflectHook\recording\`, is deleted when you close the app or press **Clear**, and anything left by a crash is deleted at the next start. Treat exported files with the same care.

## Building from source

You need 64-bit Windows, a recent stable [Rust](https://rustup.rs) toolchain with the MSVC target, and JDK 17+ for the Java agent.

```powershell
git clone https://github.com/TheftOfFire/ReflectHook
cd ReflectHook

bash java-agent/fetch-libs.sh     # downloads ASM, verifies its checksum
bash java-agent/build.sh          # builds java-agent/reflecthook-agent.jar
cargo build --release             # builds reflecthook.exe and hookcore.dll
cargo test --workspace            # runs the test suite
```

The binaries appear in `target/release/`, and the agent jar in `java-agent/`. Put `reflecthook.exe`, `hookcore.dll` and `reflecthook-agent.jar` in one folder. The exe looks for the other two next to itself.

Some tests use Wireshark's `tshark` to check the exported files; they skip themselves when it isn't installed.

## How it works

- **`reflecthook.exe`** is the single GUI application: the rules engine, the interception UI, the protocol decoders, the pcapng recorder, the optional proxy and the injector.
- **`hookcore.dll`** is injected into each target. It places inline hooks on the TLS library's read and write boundary (or, for JVM apps, `reflecthook-agent.jar` rewrites the relevant bytecode). Each captured chunk is sent to the engine over a local loopback connection, and the engine's decision (forward, edited bytes, or drop) is applied before the app continues.
- **`signatures/`** holds the build-specific addresses and byte patterns used to find functions in statically linked libraries. They are plain JSON, embedded in `hookcore.dll` at build time.

## Keeping signatures current

For stacks that are statically linked into applications, hooks are located with signatures that differ per upstream release. A poller checks upstream daily and derives the signature for each new version mechanically. New releases therefore appear regularly. 
It is recommended to download the latest version for every time you use ReflectHook since new signatures may not be supported in older builds.

## Roadmap

Currently in the works:
- Full proxy support.
- End to end crash dump.
- UI/UX improvements.

## Responsible use

ReflectHook is a debugging, reverse-engineering and security-research tool. Use it on software you own or are explicitly authorised to test, and comply with the laws and terms that apply to you. It only works on the machine it runs on, and it is not designed or supported for covert use. Issues asking for help against targets you are not authorised to test will be closed.

The authors provide the software as-is, without warranty (see the [license](LICENSE)).

## Inspired by Echo Mirage

ReflectHook is an independent project inspired by Echo Mirage, the classic Windows tool for intercepting and editing network traffic. It is not affiliated with or endorsed by Echo Mirage or its authors, and contains none of its code.

## Support
If you have any questions, issues or suggestions open an issue here on github or send me an email directly.
If you like what I do and want to support my work feel free to leave a tip here: https://ko-fi.com/theftoffire 

## License

[Apache License 2.0](LICENSE). Third-party notices are in [NOTICE](NOTICE) and, in each release, `THIRD_PARTY_LICENSES.html`.
