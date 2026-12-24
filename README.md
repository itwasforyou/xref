<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:141821,45:1f3a52,100:9c5a38&height=210&section=header&text=xref&fontSize=68&fontColor=f2ede4&desc=a%20modern%20environment%20for%20reverse%20engineering&descAlignY=68&descSize=17&animation=fadeIn" alt="xref banner" width="100%" />

<a href="https://github.com/DenverCoder1/readme-typing-svg">
  <img style="display:block; margin-top:-60px;" src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=500&size=19&duration=3000&pause=900&color=C8754C&center=true&vCenter=true&width=800&lines=Written+in+Rust+-+Desktop+UI+built+with+Tauri;Decompiler+continuously+improving" alt="Typing subtitle" />
</a>

---

<p align="center">
  <img src="https://img.shields.io/badge/version-v0.1.0-C8754C?style=flat&labelColor=202630" />
  <img src="https://img.shields.io/badge/channel-Stable-C8754C?style=flat&labelColor=202630" />
  <img src="https://img.shields.io/badge/platform-Windows-29313D?style=flat&labelColor=202630&logo=windows&logoColor=C8754C" />
  <img src="https://img.shields.io/badge/license-XSAL_1.0-29313D?style=flat&labelColor=202630" />
  <img src="https://img.shields.io/badge/Rust-29313D?style=flat&logo=rust&logoColor=C8754C" />
  <img src="https://img.shields.io/badge/Tauri-29313D?style=flat&logo=tauri&logoColor=C8754C" />
  <img src="https://img.shields.io/github/stars/itwasforyou/xref?style=flat&label=stars&logo=github&logoColor=C8754C&labelColor=202630&color=29313D" />
</p>

</div>

> [!NOTE]
> **Decompiler development**
>
> The xref decompiler is still being worked on. Instruction support, analysis and pseudocode generation are being improved over time. Results depend on the binary being analysed, and the generated pseudocode will not always match the original source code. Some instructions are not supported yet, and recovered types are based on analysis rather than exact source information.

### What xref is

xref lets you open compiled binaries and dig into how they're put together.
You can browse functions, follow calls and references, inspect strings and
memory, and turn disassembled code into readable pseudocode.

It's still work in progress, but the goal is simple: make exploring and
understanding binaries easier.

## Core features

- **Binary parsing**: Opens PE, ELF, Mach-O and raw binaries. Extracts headers, sections, imports, exports and other metadata.
- **Function discovery**: Finds functions through entry points, symbols, exports, prologue scanning, exception metadata and call targets.
- **Disassembly**: Decodes instructions and maps out basic blocks, branches, calls and cross-references.
- **Control flow analysis**: Builds control flow graphs, tracks register usage and follows relationships between functions.
- **Symbol analysis**: Resolves imported functions, demangles MSVC and Itanium names, and identifies selected compiler-generated helpers.
- **RTTI and vtables**: Recovers class information, type descriptors, inheritance relationships and virtual function tables where metadata is available.
- **Decompiler**: Converts analyzed instructions into C-like pseudocode, including functions, parameters, local variables, loops, branches and basic type information.
- **Strings and patterns**: Extracts strings and scans binaries for byte patterns.
- **Binary diffing**: Compares sections, functions and changed byte ranges between binaries.
- **Emulation**: Runs a limited set of instructions while tracking registers and memory. Also records calls and supports a few common library functions.
- **Memory and patching**: Inspects memory ranges and keeps track of byte patches in memory.

## Supported binary formats

| Format | Variants | Notes |
| --- | --- | --- |
| PE | PE32, PE32+ | Sections, imports/exports, symbols, protections, compiler hints, exception directory |
| ELF | 32-bit, 64-bit; little and big endian | Sections, program headers, symbols, dynamic info, relocations, `.eh_frame` hints |
| Mach-O | 32-bit, 64-bit; little endian | x86, x86-64, ARM and ARM64; sections, symbols, imports/exports, relocations; universal binaries currently select the first supported x86-64 or ARM64 slice |
| Raw | Any binary file | Used when no supported container format is found, such as with an unsupported or malformed PE. The library adds a warning to the parse result, but the desktop app does not display it yet. |

Malformed and truncated files are parsed with bounds checks. Big-endian Mach-O files are rejected with an error. Mach-O CPU types without a supported decoder can still be opened, but are not analysed as code.

## Supported architectures

| Architecture | Decoder | Notes |
| --- | --- | --- |
| x86-64 | Instruction decoder | Primary target; general-purpose, SSE/SSE2-4, x87 mnemonics, VEX subset |
| x86 | 32-bit decoder | Register-size aware, control-flow and operand handling |
| ARM64 (AArch64) | Decoder | 32/64-bit general-purpose, loads/stores, branches, conditional select, FP/SIMD subset |
| ARM | A32 + Thumb/Thumb-2 decoder | Data processing, load/store, multiplies, branches, common Thumb-2 forms |
| Other | Not decoded | The file can still be opened and inspected as data, but code analysis is limited |

## Disassembly and analysis capabilities

- Function and basic-block discovery using recursive descent, with overlap and branch-target checks to handle obfuscated or junk-filled code.
- Control-flow graphs with reachability, dominators and dominance frontiers used during decompilation.
- Cross-references for calls, jumps and data references. The Disassembly view shows callers and targets for the selected instruction. The library also builds a call graph with callers and callees.
- Stack-frame analysis covering saved registers, stack changes, register-based parameters, stack arguments, calling-convention hints and return-value inference.
- Automatic labels for functions, imports, exports, symbols and strings.
- RTTI and vtable recovery. Recovered class and vtable information is available through the library API.
- Signature and string searches have limits to prevent large binaries from taking too long to scan.

## Decompiler and pseudocode capabilities

The decompiler (`lib/src/analysis/decompile`) takes instructions through several stages before producing pseudocode. It converts them into an expression IR, combines states at control-flow joins, simplifies expressions, recovers types and usage, and then builds the final output.

It currently handles:

- Straight-line code, direct and indirect calls, imported functions, returns and tail calls.
- `if` and `else` statements, short-circuit conditions, `while`, `for` and `do-while` loops.
- `switch` recovery from jump tables and branch chains.
- `break`, `continue` and explicit `goto` statements when the original control flow cannot be structured cleanly.
- Parameters, stack arguments, local variables, globals, string references and basic array and pointer indexing.
- Basic type inference for integers, pointers, struct-like field layouts and common `int64_t` and `uint64_t` widths.

There are still cases where the decompiler gets things wrong or cannot recover the original structure. See [Current limitations](#current-limitations) for details. The output is meant to help read and understand code, not to serve as exact or compilable source reconstruction.

## Screenshots

These screenshots are from the Windows desktop application (`xref.exe`) with `RobloxPlayerBeta.dll` loaded. The DLL is proprietary and is not included in this repository.

| Overview | Pseudocode |
| --- | --- |
| ![Overview dashboard](docs/screenshots/overview.png) | ![Pseudocode view](docs/screenshots/pseudocode.png) |
| **Disassembly** | **Strings** |
| ![Disassembly view](docs/screenshots/disassembly.png) | ![Strings view](docs/screenshots/strings.png) |

*Overview shows file metadata, the memory map, sections and entropy for the Roblox DLL. Pseudocode shows the decompiled `sub_180f60480` function, with nested conditions and a switch. Disassembly shows `sub_1806d4d80` with the callers of the selected instruction. Strings shows extracted strings from the DLL filtered to `api-ms`, with an API set name open in the hex view.*

## Installation and setup

### Requirements

- **Rust**: Stable toolchain with Cargo (edition 2021).
- **Node.js**: `^20.19.0` or `>=22.12.0` (required by Vite 7), with npm.
- **Tauri 2 prerequisites**: On Windows, Microsoft C++ Build Tools and WebView2 (already installed on current Windows 10/11 versions). On Linux, the required Tauri system packages. On macOS, Xcode command line tools.
- **Optional Roblox tests**: Set `XREF_ROBLOX_DLL` to a local copy of `RobloxPlayerBeta.dll` to run the Roblox regression suite. The DLL is not required and is not included.

Install the dependencies:

```bash
npm install
```

## Build instructions

```bash
# Run the desktop app in development
npm run tauri dev

# Build the frontend bundle
npm run build

# Build the release desktop application
npm run tauri build

# Build the Rust library
cargo build --release -p lib

# Run the Rust tests
cargo test -q -p lib
```

The frontend build is placed in `dist/`. Tauri bundles it with the desktop application. Test fixtures are stored in `lib/tests/fixtures`.

## Basic usage

1. Start xref with `npm run tauri dev` or launch the installed application.
2. Open a binary through **File → Open Binary...** (`Ctrl+O`), or drag a file into the window.
3. The Overview tab shows file metadata and the memory map. Click a section to open it in the Hex view.
4. Switch between sidebar views using the activity rail. `Ctrl+1` to `Ctrl+4` open Symbols, Strings, Sections and Imports; `Ctrl+5` opens Search and `Ctrl+6` opens Pseudocode (the same shortcuts are shown in the button tooltips).
5. Select a function in the Pseudocode view to decompile it. From the Pseudocode or Disassembly view you can switch between pseudocode, disassembly and hex for the same function. Select an instruction in the Disassembly view to see its references.
6. Press `Ctrl+K` or `Ctrl+P` to open the command palette. It can search functions, symbols, strings, imports and commands.

### Using the library

The Rust library can also be used without the desktop application.

```rust
use lib::analysis::decompile::DecompileOptions;
use lib::session::Session;

fn main() -> Result<(), String> {
    let session = Session::open("program.exe")?;
    let view = session.view();

    println!("{} - {} {} ({} functions)", view.name, view.format, view.arch, session.functions().len());

    if let Some(result) = session.decompileWith(view.entry, &DecompileOptions::default()) {
        println!("{}", result.code);
    }

    Ok(())
}
```

The `Session` API also provides `disasm`, `graph`, `xrefs`, `ir`, `search`, `scanPattern`, `diff`, `emulate` and `patch`. Some of these operations are only available through the Rust library and do not have a dedicated view in the desktop application yet.

## Project structure

```text
xref/
├─ lib/                    Rust analysis and decompilation library
│  ├─ src/analysis/        analysis, frame recovery, IR, decompiler, demangling,
│  │                       strings, RTTI, emulator, scanner/diff, signatures
│  │  └─ decompile/        expression IR, type/usage recovery, emitter, graph helpers
│  ├─ src/arch/            x86, x86-64, ARM/Thumb and ARM64 decoders
│  ├─ src/bin/             PE, ELF and Mach-O parsers plus raw fallback
│  ├─ src/util/            shared result types, hashing helpers
│  ├─ src/session.rs       Session API, caches and patch storage
│  └─ tests/               fixture regression tests and optional Roblox suite
├─ src/                    React + TypeScript frontend
│  ├─ core/                state store, backend bridge, formatting, syntax highlighting
│  ├─ widgets/             overview, hex, disassembly, sidebar lists, tabs, palette
│  ├─ dialogs/             settings dialog
│  ├─ menus/               menu bar and shortcuts
│  ├─ themes/              design tokens and layout styles
│  └─ common/              shared UI components
├─ src-tauri/              Tauri 2 commands and bundle configuration
├─ assets/                 application icon
├─ docs/screenshots/       screenshots used in this README
├─ CONTRIBUTING.md         contribution guide
├─ README.md               this file
└─ LICENSE                 XSAL 1.0 license text
```

## Current limitations

- **Decompiler:** The output is based on heuristics. It can contain incorrect types, unnecessary temporary variables, missed abstractions or `goto` statements where the original structure could not be recovered. Complex functions can also exceed the analysis time or block budget. Truncated results are marked.
- **No IDA or Ghidra feature parity:** xref does not have a plugin ecosystem, debugger, full type system or signature database. C++ class recovery is limited to basic RTTI and vtable information. It cannot rewrite binaries or produce modified executables.
- **Instruction support:** Some x87, VEX/AVX and uncommon or system instructions are not fully supported. These may appear as opaque or unsupported instructions. Big-endian Mach-O files are not supported. CPU families outside the supported x86 and ARM decoders can still be inspected as data but are not analysed as code.
- **RTTI and library identification:** Only a limited set of compiler-generated patterns is recognised. Stripped or heavily obfuscated binaries may have very few useful names.
- **Analysis limits:** Large functions are subject to default budgets. For example, `Session::decompile` has a default limit of 5 seconds, while the desktop command allows more time. Hex viewing and search are also bounded to keep the application responsive. Failed hex pages can be retried. Analysis runs in memory and can use a lot of RAM for large or heavily obfuscated binaries. Very large functions can produce tens of thousands of pseudocode or disassembly lines and slow down the interface while they render.
- **Library-only features:** Call graphs, diffing, patch records, emulation, pattern scanning and RTTI lists are available through the Rust API but do not have dedicated views in the desktop application yet. The Disassembly view shows references for a selected instruction only. Patches are stored in memory and are not written back to files.
- **Platform support:** Development and testing currently focus on Windows. Other platforms are not part of the tested release process.

## Roadmap

Some things I'd like to work on next:

- Improve pseudocode output, especially temporary variables, conditions, loops, switches and struct or array recovery.
- Add support for more instructions that appear in real-world x86-64, ARM64 and ARM binaries.
- Add regression tests for fixed bugs and keep the optional local Roblox test suite working.
- Bring more library features into the desktop application, including call graphs, vtables, classes, diffing and emulation.
- Improve performance and memory usage when working with large binaries.

This list is a rough direction for development, not a promise of specific release dates.

## Contributing

Contributions are welcome. Before opening a pull request, read [CONTRIBUTING.md](CONTRIBUTING.md) for setup instructions, build and test commands, coding guidelines, attribution and fork requirements.

Keep changes focused, include regression tests when fixing bugs, and do not commit proprietary binaries or personal debug files. Please also document any changes that affect existing behaviour.

## License

xref is released under the [XREF Source-Available License 1.0 (XSAL 1.0)](LICENSE).

XSAL 1.0 allows you to use xref for personal, educational, research and professional purposes, including commercial work. You may study, modify and fork the code. You may redistribute xref and modified versions free of charge if you keep the license, give attribution and clearly mark modified versions. You may not sell xref or derivative versions, or charge for access to them.

XSAL 1.0 is a custom source-available license, not an OSI-approved open-source license. Third-party dependencies keep their own licenses.

## Credits and acknowledgements

xref uses several open-source projects:

- [Rust](https://www.rust-lang.org/) and Cargo for the analysis library.
- [Tauri](https://tauri.app/) for the desktop application.
- [React](https://react.dev/) and [Vite](https://vite.dev/) for the frontend.
- [lucide-react](https://lucide.dev/) for icons.
- [serde](https://serde.rs/) for serialization.

The README design takes inspiration from [awesome-readme](https://github.com/matiassingers/awesome-readme), [capsule-render](https://github.com/kyechan99/capsule-render) and [readme-typing-svg](https://github.com/DenverCoder1/readme-typing-svg).

`RobloxPlayerBeta.dll` is proprietary software owned by Roblox Corporation. It is not included in this repository. All trademarks belong to their respective owners.

<div align="center">
  <sub>xref v0.1.0. Experimental, built with care and healthy skepticism.</sub>
</div>