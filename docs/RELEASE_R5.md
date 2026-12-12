# R5 — Shared terminal / Общий терминал

Runtime 0.1.0-alpha.7. Windows x64 unsigned alpha prerelease. R4 remains available unchanged.

R5 adds shared visible and hidden PTY sessions to the existing Files & Terminal module, with explicit local interactive enrollment. Local owner input and agent input address the same process. Reattachment does not replay old terminal queries. Normal command grants and durable jobs remain independent. Linux Agent shared-terminal operations reuse the existing authenticated channel. No new service, tunnel, or desktop automation runtime.

Native source tests passed for hidden sessions, same-process reuse, owner input, protected local synthetic password, Ctrl+C, reopening, and revocation. The Personal Bridge equivalent was independently exercised on Windows and Linux. Public Portable cloud-client acceptance, independent security review and signing are not established. See [the usage and scope guide](SHARED_TERMINAL_R5.md). Selected Portable regression: 310 discovered, 303 passed, 7 skipped, zero errors. Frozen Core package check and actual MCP SDK stdio hidden/visible terminal start, input, output, same-PID reuse and stop passed without Python on PATH. Recovery helper passed its independent PE/opt-out smoke. Technical notice inventory: 195 component entries, 498 notice sections. Installer lifecycle acceptance is recorded separately with the release checksums. The standard Windows hardlink rejection remains in force.

Offline Windows Sandbox accepted the exact R4 to R5 active-Recovery upgrade, terms gate, repair, uninstall and reinstall, with the original settings, DPAPI vault and owner note preserved. Reinstall did not enable opted-out Recovery.
