# Ultimate Optimizer

A Windows 10/11 tuning tool you can actually trust: one PowerShell file, no installer, no downloads, no telemetry. It shows what your hardware is doing, fixes real misconfiguration and explains every change. Every change can be undone with one button.

![Live monitor](docs/screenshots/live-monitor.png)

## What it does

| Page | What you get |
| --- | --- |
| **Live monitor** | CPU, memory, commit charge and GPU 3D load with 60-second graphs; a physical-memory breakdown (in use / modified / standby / free); top processes by memory. Memory tools: purge standby list, flush modified list, trim working sets, optional auto-purge below a free-memory threshold. |
| **Hardware audit** | PASS / WARNING / ACTION NEEDED checks for CPU (power plan, core parking, max processor state, virtualization), GPU (driver age, Resizable BAR on cards that support it, HAGS, MPO, Game Mode), memory (channels, XMP/EXPO heuristic, pagefile), storage (SSD/HDD, health, TRIM, free space) and network. One-click `DISM /RestoreHealth` and `sfc /scannow` with live progress. |
| **Performance** | Ultimate Performance plan, core unparking, foreground priority, Game Mode, HAGS, TRIM, MPO workaround, plus vendor sections that only appear for your hardware: NVIDIA (MSI interrupts, telemetry), AMD (ULPS, shader cache), Intel (power throttling). Presets: Recommended / Maximum / Minimal. |
| **Network latency** | Per-adapter tuning only where your driver exposes the setting (roaming aggressiveness, Wi-Fi/Ethernet power saving, EEE, packet coalescing, buffers), TCP auto-tuning / RSS / ECN, and a DNS benchmark. The benchmark measures real lookup times against Cloudflare, Google, Quad9 and your current resolver, then can switch you to the fastest. |
| **Startup apps** | Every Run-key and Startup-folder entry with its publisher. Disabling uses the same switch as Task Manager, so nothing is deleted. |
| **Cleanup & debloat** | Measures, then cleans temp folders, Delivery Optimization and Windows Update caches, error reports, and optionally shader caches and Prefetch. Lists removable Store apps; nothing is pre-selected. |
| **Safety & undo** | The change journal and **Undo all changes**. |
| **Appearance** | Five themes (Graphite, Midnight, OLED, Sand, Paper), any accent colour, 90-150% scale, density, corner style, interface and data fonts, which pages appear in the sidebar, and the start page. |

| | |
| --- | --- |
| ![Audit, Paper theme](docs/screenshots/audit-paper-theme.png) | ![Performance, Midnight theme](docs/screenshots/performance-midnight-theme.png) |
| ![Appearance](docs/screenshots/appearance.png) | |

## Safety model

Nothing changes until you press an Apply / Clean / Remove button. Before the first change in a session:

1. A **System Restore point** is created. If Windows refuses (System Protection off), nothing is changed unless you explicitly allow it on the Safety page.
2. Every registry key about to be edited is **exported to a `.reg` file** in `Desktop\UltimateOptimizer_Backup_<timestamp>\`.
3. The **original value** of every change goes into a journal: registry values, services, scheduled tasks, power plans, adapter properties, TCP settings, DNS servers and startup entries. **Undo all changes** replays that journal newest-first and restores the exact original values. Values that did not exist before are deleted again.

Two actions cannot be undone from the journal, and the app tells you so before running them: removing Store apps (reinstall from the Store) and Winsock reset (a repair action).

## What it deliberately does not do

- **No "RAM cleaner" theatre.** Standby memory is a cache Windows hands to apps instantly. The memory tools say exactly what they did, for example "standby 5.4 GB -> 0.3 GB, Available unchanged". They are meant for the known standby-list stutter in some games, not for making a number look better.
- **No placebo tweaks.** TCP Chimney (deprecated, does nothing on Windows 10/11) is skipped. Packet Coalescing is offered *off* because turning it on adds latency. NVIDIA shader cache size has no documented registry value, so the app opens NVIDIA Control Panel instead of guessing.
- **Nothing that breaks Windows Update, Defender or the Store.** Memory Integrity (HVCI) is reported, never changed.
- **No network access** except the DNS benchmark's lookups and pings to the four resolvers it tests.

## Requirements

- Windows 10 or 11 (x64 or ARM64)
- Windows PowerShell 5.1, which ships with Windows. The script relaunches itself in it if you start it from PowerShell 7.
- Administrator rights. The script asks via UAC.

## Run it

1. Download `UltimateOptimizer.ps1` (or clone the repo).
2. Open PowerShell in that folder and allow scripts for this window only:
   ```powershell
   Set-ExecutionPolicy Bypass -Scope Process -Force
   ```
3. Run it and accept the UAC prompt:
   ```powershell
   .\UltimateOptimizer.ps1
   ```

If Windows says the file "came from another computer", run `Unblock-File .\UltimateOptimizer.ps1` once, or read the script first. It's plain text, and you should.

## Keyboard

| Keys | Action |
| --- | --- |
| `Ctrl+1` ... `Ctrl+8` | Jump to page |
| `F5` | Refresh the current page |
| `Ctrl+Plus` / `Ctrl+Minus` / `Ctrl+0` | Interface scale |
| `Ctrl+T` | Cycle themes |

## Files it writes

| Path | Contents |
| --- | --- |
| `%ProgramData%\UltimateOptimizer\journal.json` | Original values for undo |
| `%ProgramData%\UltimateOptimizer\optimizer.log` | Activity log |
| `%ProgramData%\UltimateOptimizer\settings.json` | Appearance and auto-purge settings |
| `Desktop\UltimateOptimizer_Backup_<timestamp>\` | `.reg` exports, journal copy, list of removed apps |

## How it's built

A single `.ps1` containing a WPF interface (XAML), a small C# helper compiled at start-up by the .NET Framework that ships with Windows (memory-list control, CPU sampling, safe folder cleanup that never follows junctions), and a PowerShell engine. Long tasks run in background runspaces so the window never freezes.

## License

[MIT](LICENSE)
