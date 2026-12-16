# Terminal interface and visual theme

LupoHack's CLI uses a dependency-free, shared presentation layer in `src/lupohack/console.py`. The interactive menu and direct command prompts use a restrained amber/gold, white/silver, and graphite palette. Green, yellow, red, and cyan distinguish success, warning, error, and running states. Headings use bold ANSI styling and ASCII rules; the banner uses the existing ASCII wordmark and fox mark, with a compact variant for narrow terminals.

## Compatibility and accessibility

- Colors are emitted only when standard output is an interactive terminal, `TERM` is not `dumb`, and `NO_COLOR` is not set.
- Set `NO_COLOR=1` to disable styling. Redirected output stays free of ANSI escape sequences.
- The banner and section borders use ASCII characters; they do not require a special font or Unicode box drawing.
- JSON result keys and values receive token-aware color only on an interactive terminal. Redirected/piped JSON remains plain and valid; output streamed from external commands is never decorated.
- ANSI styling can make text bolder or more distinct, but it cannot reliably change the terminal emulator's font family or point size. Set the font size in the Kali terminal profile/preferences. The precise setting depends on the terminal emulator and display scaling.
- No startup delay or fabricated initialization/readiness result is added. Real tool and device availability continues to be reported by the existing diagnostics and integration checks.

## Scope and validation

The shared theme is applied to the startup banner, main/category menu headings, menu choices, interactive prompts, and common CLI status/error messages. This is not a full-screen TUI: command execution, result models, authorization checks, keyboard input, and external tool output remain unchanged. Automated tests validate color fallback and menu behavior; a real Kali terminal and Android device are not available in this development environment, so emulator-specific appearance, terminal resizing, and device behavior must be checked on the user's system.
