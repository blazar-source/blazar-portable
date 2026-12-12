# Third-party notices / Лицензии сторонних компонентов

The R3 Windows EXE and ZIP contain THIRD_PARTY_NOTICES.txt, THIRD_PARTY_COMPONENTS.json, BINARY_TERMS.txt and the original Certifi source archive under THIRD_PARTY_SOURCE. The notice collection includes original upstream notices for Python, embedded native libraries, the packaged Python distributions, Node.js, Playwright, PyInstaller and NSIS, and a conservative checksum-verified Cargo.lock inventory. Not every Cargo.lock entry is linked on Windows.

The CPython 3.11.9 Windows DLLs (including the Visual C++ runtime, OpenSSL and libffi) were compared byte-for-byte against the official embeddable distribution. Windows 10/11 supplies UCRT; no local UCRT/APISet or MFC DLLs or unused win32ui component are included. PyInstaller uses its distribution exception. NSIS uses stock zlib compression. Upstream licenses govern their components; PolyForm Noncommercial applies to BLAZAR-authored code only.

See [binary terms](../BINARY_TERMS.txt), [licensing](LICENSING.md), the [public release](https://github.com/blazar-source/blazar-portable/releases/tag/v0.1.0-alpha.6-r4), and Microsoft [redistribution guidance](https://learn.microsoft.com/en-us/cpp/windows/redistributing-visual-cpp-files). Original notices in the shipped package are authoritative. This is a technical redistribution review, not a legal opinion or guarantee of future dependencies.

The tested build uses CPython 3.11.9 / OpenSSL 3.0.13; it is not a current security-patched runtime guarantee. Use the alpha on authorized devices, keep Windows updated, do not expose local listeners, and watch for dependency/security updates. Code signing and independent security review remain open.

Русский: в EXE и ZIP входят оригинальные лицензии и перечень компонентов; лицензия BLAZAR остаётся PolyForm Noncommercial. Неиспользуемые MFC и системные UCRT/APISet удалены. Сборка не подписана, обновление зависимостей и независимый аудит безопасности остаются отдельными задачами.

## R4 optional Computer Use

The R4 package contains the original CursorTouch Windows-MCP 0.9.1 MIT notice,
hash-pinned requirements and the BLAZAR setup preset. It does not redistribute
the additional Python 3.14 runtime, uv executable or its Python wheels.
They are retrieved from the official distribution sources only when the owner
chooses preparation; original upstream wheel metadata and Python license
remain in that per-profile installation. The existing Core redistribution
review still applies to the unchanged Python 3.11 baseline.

## R5 shared terminal

The R5 distribution adds pinned pywinpty 3.1.2 (official wheel), Microsoft.Windows.Console.ConPTY 1.25.260930003 (MIT), and WinPTY 0.4.3 (conda-forge build h57928b3_5). Bundled native binaries were checked byte-for-byte against the reviewed wheel and the respective upstream packages. Original notice texts, exact hashes and the expanded 153-entry conservative Rust lock inventory are included in the release assets. The previous R4 binary terms remain unchanged and apply to R5. This is a technical redistribution review, not an independent legal audit.
