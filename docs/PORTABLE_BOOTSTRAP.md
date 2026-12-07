# BLAZAR Portable — installer/bootstrap alpha

**This is the optional source bootstrap; Windows users can download the ready-made R3 EXE or ZIP.** It is a
one-launch setup *once Python 3.11+ is installed*, without manually creating
a virtual environment or running `pip`. Python must not be run as root/sudo.

## Windows — three steps

1. Download/clone the **public Portable source** into its own directory,
   not inside an existing BLAZAR installation. Python 3.11+ must be installed.
2. Double-click **`Start-BLAZAR-Portable.cmd`**. Read the three changes it
   lists, then type `INSTALL` if you agree. The script creates its own
   `.venv-portable`, downloads the pinned MCP SDK and checks the actual tools.
3. The six-step wizard opens in your browser. Choose Diagnostics if needed,
   preview the exact configuration, confirm it, then copy the local MCP client
   launch settings.

If Python is missing, the launcher explains the prerequisite and stops. It
does **not** install a global Python or request administrator privileges.

### Repair and removal (Windows)

- Double-click `Repair-BLAZAR-Portable.cmd`, read its plan and type `REPAIR`.
  A new environment is installed and tested **before** replacing the old one;
  if installation fails, the old environment remains.
- Close the wizard/MCP client. Double-click `Uninstall-BLAZAR-Portable.cmd`,
  read its plan and type `REMOVE`. It removes only the managed environment,
  leaves source files and user settings, and can be reinstalled later.

## Ubuntu LTS — three steps

1. Install Python 3.11+ and its standard `venv` support if missing. No sudo
   is needed for subsequent BLAZAR operations.
2. In a terminal opened in the public Portable source folder, run:

   ```bash
   bash start-blazar-portable.sh
   ```

   Check the plan and type `INSTALL` to continue. The environment and pinned
   dependency will be prepared without changing system packages.
3. Complete the same graphical wizard in the opened browser.

Repair: `bash start-blazar-portable.sh repair`.
Uninstall: `bash start-blazar-portable.sh uninstall`.
Check readiness without changing anything: `bash start-blazar-portable.sh status`.

If graphical file execution is enabled on a supported desktop, the shell
launcher can also be marked executable and opened there. For reliable behavior
across Ubuntu file managers, use the `bash` command shown above.

## What is installed and what is not

| Item | Action |
| --- | --- |
| `.venv-portable/` inside this checkout | New **user-owned** isolated Python environment (only after consent) |
| `mcp==1.30.0` | Pinned Core SDK, installed inside that environment, network required |
| `.blazar-portable-managed.json` marker inside the venv | Required proof of bootstrap ownership for repair/remove |
| Portable settings in OS user configuration folder | Created **only** after a separate wizard confirmation |
| System Python, `pip` globals, services, firewall, VPN, SSH, existing Agents/Bridge | **Never modified** |
| Mail, Telegram, Blender, REAPER, Browser, remote HTTPS Gateway | Not installed or activated in this milestone |

The bootstrap uses a temporary stage environment and checks the real MCP
registry **before** promoting it to active. A failed dependency install should
leave the previous working environment untouched. It does not ask for service
passwords, tokens, mailbox credentials or VPN access.

To avoid deleting foreign data, repair/removal is refused when `.venv-portable`
has no matching ownership marker or is a link. Only the exact named product
directory is eligible; it never recursively deletes a user profile or source
checkout. Uninstall removes *reinstallable dependencies*, not your projects.
If a file is locked or a failure interrupts cleanup, check the error before
trying again. Existing settings are retained by default. Expert option
`python -m portable.bootstrap uninstall --archive-settings` moves a valid
Portable configuration to a timestamp-free, unique backup filename, without
destroying its contents.

The owner marker is for **accidental cross-project protection**, not a
cryptographic defense against malicious local administrators or a compromised
source checkout. Before publishing binaries, add signatures and provenance.

## CI and technical use

```bash
python -m portable.bootstrap status
python -m portable.bootstrap install --yes
python -m portable.bootstrap repair --yes
python -m portable.bootstrap uninstall --yes
```

`--yes` is only for automated, isolated test machines. Human launchers show
the plan and require typed consent. Local GUI follows
[the six-step guide](PORTABLE_WIZARD.md). The portable CLI already uses the
venv's Python to start `python -m portable wizard` internally. Real web-model
integration remains **NOT_RUN**.
