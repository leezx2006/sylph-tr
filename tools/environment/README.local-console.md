# Windows local console

## Connected demonstration (2026-11-10)

On this configured machine, double-click `D:\sylph-tr\start-demo.cmd`, or run
`powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools/environment/start_demo_console.ps1`.
Open http://127.0.0.1:3000/. The wrapper verifies the production build, builds it if necessary
while services are stopped, and starts both services using the existing authenticated launcher.
If its own services are already running with an unchanged build, it returns the existing URL.
It never terminates an unknown process or silently restarts an active task. After source edits,
finish/cancel the current task, use `stop_local_console.ps1`, then start again.

In **协议原文**, expand **演示样例 · 签名挑战响应**, select **载入演示并前往生成设置**,
then **生成并验证**. The sample contains public, manually authored requirements, not saved
proof results or model output. It runs the real compiler, Lean checks, rule checks and Tamarin.
See [demo-runbook.md](../../docs/competition/demo-runbook.md) for the verified demonstration
and the distinction between tool output and strict acceptance.

The active verifier runs in the dedicated **WSL 2** distribution `Sylph-TR`. `.env.local`
selects it with `SYLPH_TR_WSL_DISTRIBUTION=Sylph-TR`; the default remains `Ubuntu-24.04`
for existing installations. Both Tamarin and Lake wrappers honor this selection. The bounded
proof runner pins the selected distribution in its runtime identity and checks actual denied
allocation and mapping before starting a prover. Both memory probes passed on this deployment.
Do not replace the probes with a forced readiness flag.

The shared WSL 1 distribution `Ubuntu-24.04` was **not converted**. It also hosts other
projects' services: do not export, stop, convert it, or use `wsl --shutdown` for this project.
The isolated distribution was imported from the official Ubuntu 24.04.5 WSL image with SHA-256
`bb415d824822c4b878125729af451a5d18fb13d1cf5cbed9a7393ad64ac6039e`.
Tools are Tamarin 1.12.0, Maude 3.2.1, and Lean 4.33.0. Current receipts are under
`artifacts/demo-readiness-20261109/` (the preparation crossed midnight).

For the offline finals profile, production build verification, three public cases and recovery steps, see [offline-finals.md](../../docs/competition/offline-finals.md). Default development behavior below is unchanged. `-Mode production -Offline` is limited to inspection/preparation; it does not enable model or prover execution or attest an OS-level air gap.

Run from `D:\sylph-tr` using Windows PowerShell 5.1 or PowerShell 7. The default `-RuntimeProfile auto` selects `.venv-vector\Scripts\python.exe` when present, otherwise `.venv\Scripts\python.exe`. Select `-RuntimeProfile core` or `vector` explicitly when needed; `-Python` overrides the profile. It does not install dependencies, configure a model account, or create an acceptance trust store.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools/environment/start_local_console.ps1 -CheckOnly
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools/environment/start_local_console.ps1
```

`-CheckOnly` resolves executables, checks the local frontend dependencies and available ports, and starts no service. If Node is outside `PATH`, supply `-Node 'C:\absolute\path\node.exe'`, or keep its absolute `node` path in the ignored `.local/environment.json` machine configuration. An explicit parameter wins, followed by command discovery, conventional install locations, then the local configuration. `-Pnpm` accepts a `.cmd`, `.exe`, or the installed `pnpm.cjs` path; the configuration can also supply `pnpm_cli` or `pnpm_wrapper`. pnpm is used to install the locked frontend dependencies; the launcher starts the repository's installed vinext CLI directly through Node.

To install frontend dependencies without changing global `PATH`:

```powershell
Set-Location D:\sylph-tr\apps\benchmark-web
& 'C:\absolute\path\node.exe' 'C:\absolute\path\pnpm.cjs' install --frozen-lockfile
```

For a vector-enabled environment, select it explicitly for both checks and startup:

```powershell
Set-Location D:\sylph-tr
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools/environment/start_local_console.ps1 -Python D:\sylph-tr\.venv-vector\Scripts\python.exe
```

The backend reads its existing `.env`, `.env.local`, or `SYLPH_TR_ENV_FILE` configuration. An inherited `TAMARIN_PROVER` takes precedence; the launcher does not select a WSL prover automatically. Model access and verifier availability must be configured and checked separately.

The frontend listens on `127.0.0.1:3000` and the backend on `127.0.0.1:8788`. The launcher refuses occupied ports. It waits for listeners owned by its recorded process trees and rolls back its own processes if startup fails. Logs are under `artifacts/local-console-*`; `.local/console-state.json` records executable paths, exact command lines, creation times, and PIDs, without token values.

Two random local authentication secrets are persisted in `.local/console-auth/` with a current-user-only DACL. Restarts reuse them. These secrets authenticate the local browser and backend; they are not model credentials or semantic acceptance evidence. The launcher restores the caller's environment after starting its children.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools/environment/stop_local_console.ps1 -CheckOnly
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools/environment/stop_local_console.ps1
```

Stop validates both recorded roots before stopping either, then stops those processes and their captured descendants. It checks creation time, executable path, and exact command line immediately before each stop, so a reused PID is refused. Credentials and logs remain for the next start. If ownership cannot be verified or an older state lacks identity metadata, inspect that state and the live process separately; the scripts do not terminate it by port number or process name.

Offline launcher regressions run both installed PowerShell versions and mock process creation, listeners, and termination; no model, web service, or prover is started:

```powershell
.venv\Scripts\python.exe tools/maintenance/check_repository_layout.py -q tests/integration/test_local_console_secrets.py tests/integration/test_local_console_launcher.py
```

## Historical WSL 1 deployment (superseded by the isolated WSL 2 runtime above)

This machine has an imported `Ubuntu-24.04` **WSL 1** instance under `D:\sylph-tr\.local\wsl`. This route uses the already enabled Windows Subsystem for Linux component and does not enable Virtual Machine Platform, change BIOS settings, or reboot Windows. Ubuntu supports WSL 1 with a reduced set of Linux system calls and without systemd; this setup runs command-line tools directly. See the [Microsoft import command](https://learn.microsoft.com/windows/wsl/reference#import-a-distribution) and [Ubuntu's WSL version comparison](https://ubuntu.com/wsl/docs/latest/explanation/compare-wsl-versions/).

The installed tools are Tamarin **1.12.0**, Maude **3.2.1**, and Lean **4.33.0** (Lake reports **5.0.0** for this Lean release). The wrappers select that instance explicitly:

```dotenv
TAMARIN_PROVER=D:\sylph-tr\tools\environment\tamarin-wsl.cmd
SYLPH_TR_LAKE_PATH=D:\sylph-tr\tools\environment\lake-wsl.cmd
```

The Tamarin wrapper retains the repository's recognized adapter body and uses `/usr/local/bin/tamarin-prover`. The Lake wrapper invokes `/opt/lean-4.33.0-linux/bin/lake`; it maps both the working directory and drive-qualified Windows file arguments to `/mnt/<drive>/...`. The `.cmd` entry points invoke Windows PowerShell 5.1. Actual checks covered a Windows temporary Lean probe, true and false evaluation results, and a D-drive file path containing spaces.

Minimal version and build checks are:

```powershell
Set-Location D:\sylph-tr
& .\tools\environment\tamarin-wsl.cmd --version
& .\tools\environment\lake-wsl.cmd --version
Set-Location .\formal
& ..\tools\environment\lake-wsl.cmd build
```

Installation evidence is local and ignored by Git:

- `.cache/ubuntu-wsl/rootfs-verification.json` records the official Ubuntu image URL, size and verified SHA-256; the downloaded `SHA256SUMS` is beside it.
- `.cache/toolchains/setup-fixed-cli.sh` records the fixed tool installation, including Maude's accompanying `.maude` data files. `.cache/toolchains/maude-release-metadata.json` records the official release asset and observed download hash; the older Maude release provides no publisher digest.
- `.cache/toolchains/proof-toolchain-fingerprint.json` records the existing identity policy's actual executable hashes and versions.
- `.cache/toolchains/independent-smoke-receipt.json` records one independent Tamarin reachability lemma, run through the existing bounded runner with a 30-second deadline, 4-GiB memory setting and 1-MiB output limit. It returned `verified`, exit code 0 and no stop reason; no model was called.
- `.cache/toolchains/lean-build.log` records the successful standard 14-job build. `lean-bridge-receipt.json` records actual Windows-to-WSL Lean probe results.

The images came from [Ubuntu's official release directory](https://releases.ubuntu.com/noble/), [Tamarin 1.12.0](https://github.com/tamarin-prover/tamarin-prover/releases/tag/1.12.0), [Maude 3.2.1](https://github.com/maude-lang/Maude/releases/tag/3.2.1), and [Lean 4.33.0](https://github.com/leanprover/lean4/releases/tag/v4.33.0). These cache files describe this deployment; a fresh clone must obtain and verify its own toolchain.

There is a measured WSL 1 limitation: setting `RLIMIT_AS` to 256 MiB was accepted, but a 512-MiB allocation still succeeded (`.cache/toolchains/resource-limit-probe.log`). Thus this setup has **not** validated a hard address-space limit. The supervisor's RSS monitoring is a separate mechanism; it must not be presented as proof that WSL 1 enforces `RLIMIT_AS`. Version readiness, a successful build and the small prover smoke also do not establish natural-language fidelity or strict semantic acceptance.

The deployment fix now verifies actual denied allocation and anonymous mapping, both during runtime fingerprinting and again immediately before a prover child could start. Unsupported or inconclusive memory enforcement blocks synchronous and resumable execution. On this WSL 1 machine the API reports `tamarin.runtime.memory_limit_unsupported`, keeps Tamarin `installed=true` but `ready=false`, and disables dependent proof capabilities. The original small smoke receipt is retained as raw evidence from before this guard correction; it is not a passing receipt for the final bounded runtime. No second Tamarin proof was run.

The earlier setup prepared the Windows virtualization feature without restarting. The current
deployment uses a separate WSL 2 import, not conversion of the shared distribution. Historical
feature and WSL 1 receipts remain for audit; use the current runtime probe and actual execution
records when assessing readiness.
