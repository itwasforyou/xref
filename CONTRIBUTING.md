# Contributing to xref

Thank you for your interest in xref. xref is an early experimental project, so focused fixes and well-tested improvements are more valuable than large speculative changes.

By contributing, you agree that your contributions are provided under the project's license, the XREF Source-Available License 1.0 (XSAL 1.0). See `LICENSE` for the full terms.

## 1. Set up the development environment

Required tools:

- **Rust** stable toolchain (edition 2021) with Cargo.
- **Node.js** `^20.19.0` or `>=22.12.0` (required by Vite 7) and npm.
- **Tauri 2 prerequisites**:
  - Windows: Microsoft C++ Build Tools and WebView2 runtime.
  - Linux: the Tauri system packages (WebKitGTK, GTK, etc.).
  - macOS: Xcode command line tools.
- A code editor with Rust and TypeScript support is recommended.

The project is a Cargo workspace with two crates:

- `lib`: analysis and decompilation engine.
- `src-tauri`: Tauri 2 shell and IPC commands.

The frontend is a Vite + React + TypeScript app in `src/`.

```bash
git clone <your-fork-url> xref
cd xref
npm install
```

## 2. Build and test

Run commands from the repository root.

```bash
# Frontend typecheck and production bundle
npm run build

# Rust engine library build
cargo build --release -p lib

# Engine library unit tests
cargo test -q -p lib --lib

# Full engine test suite (fixture tests included)
cargo test -q -p lib

# Run the desktop app in development
npm run tauri dev

# Build the release desktop app
npm run tauri build
```

Notes:

- The full `cargo test -q -p lib` suite loads real fixture binaries from `lib/tests/fixtures`.
- `lib/tests/roblox_real.rs` is optional and runs only when the `XREF_ROBLOX_DLL` environment variable points to a local copy of `RobloxPlayerBeta.dll`. For example: `XREF_ROBLOX_DLL=/path/to/RobloxPlayerBeta.dll cargo test -q -p lib`. Never commit that DLL or any other proprietary binary. When the variable is unset or the file is missing, the tests report a skip.
- Do not commit build artifacts (`target/`, `dist/`, `node_modules/`, generated Tauri files) or editor state.

## 3. Code quality expectations

- Keep changes small, focused and consistent with the existing style. Do not reformat unrelated code or introduce new dependencies without a clear reason.
- **Do not sacrifice correctness for benchmark numbers or cleaner-looking output.**
- Preserve the existing visual identity of the UI. Do not redesign the layout, change the design system or add unrelated features.
- Rust: keep parser and analysis code bounds-checked and overflow-safe on malformed input. Avoid panics (`unwrap`, indexing, unchecked arithmetic) in code reachable from file parsing, analysis, decompilation or IPC.
- TypeScript/React: keep components typed, avoid `any`, keep state updates immutable and keep styles in the existing theme files.
- Comments: write self-explanatory code. Keep comments that explain invariants, safety, widths, state machines, calling conventions or non-obvious decisions. Remove temporary, outdated or personal notes, and leave compiler directives such as `--!strict` untouched.
- Error handling must be explicit. User-facing errors should be actionable. Library errors should not panic on untrusted input.

## 4. Testing requirements

- Add a regression test for every bug fix and for new behavior that can be tested.
- Run at least `cargo test -q -p lib --lib` (or the full `cargo test -q -p lib` when touching parsing, analysis or decompilation) and `npm run build` for frontend changes.
- Do not weaken, skip or delete existing assertions to make a change pass. Fix the cause.
- Keep tests deterministic and fast where possible. Fixture tests belong in `lib/tests/` or `lib/src/**` unit test modules. Explain non-obvious crafted byte sequences with a short assembly comment.

## 5. Pull request expectations

A good pull request:

- Describes **what** changed and **why**, and lists user-visible effects.
- Is scoped to one concern. Split unrelated cleanup into separate PRs.
- Includes tests and documentation updates where relevant.
- Passes the checks listed above. Mention what you ran and what you could not run.
- Does not include secrets, API keys, personal paths, proprietary binaries, debug dumps or temporary files.
- Does not create release commits, tags or releases unless explicitly asked by a maintainer.

For UI changes, include a real screenshot or a clear description of before and after behavior. Do not fabricate screenshots or test output.

## 6. Attribution requirements

- Preserve the original copyright, license and ownership notices in source files and distributions.
- Retain clear attribution to the original xref project and its copyright holder.
- Do not falsely claim authorship or ownership of the original project.
- Do not imply endorsement or official affiliation with the original project.
- If you use code or ideas from another project, provide appropriate credit and respect its license.

These requirements are part of XSAL 1.0. See sections 3, 4 and 10 of `LICENSE`.

## 7. Fork requirements

- Forks and derivative works must retain XSAL 1.0 and its full license text.
- Preserve the original copyright and attribution notices. Additional notices for your own modifications may be added alongside them.
- Clearly identify modified versions and describe the changes made.
- Do not present a fork or derivative work as the official xref project.
- You may use a different name, logo or branding for your fork, provided the required attribution and license notices remain intact.
- You may use xref and its derivatives internally in a commercial business, but you may not sell or commercially distribute the software or derivative works, or charge for access to or distribution of them.

These requirements are part of XSAL 1.0. See sections 2, 3, 4, 5 and 10 of `LICENSE`.

## 8. Documenting modifications

For any publicly distributed modification or derivative work:

- Include a clear notice describing what was changed.
- Preserve the original attribution and full license text. Add your own notices separately.
- State in the README or distribution that the work is a modified version or fork of xref.
- Keep a record of changes, for example through commit history, a changelog or a notice file.

For ordinary pull requests, documenting changes in the PR description and commit message is sufficient. The maintainer will decide how to record them in release notes.

## 9. Reporting issues

When filing an issue, include:

- xref version or commit, operating system and build mode.
- The binary format and architecture. Do not attach proprietary binaries. Use a minimal reproduction or fixture if possible.
- Exact steps to reproduce, expected result and actual result.
- Relevant logs, warnings or pseudocode snippets, and whether the result was truncated.

## 10. License questions

The `LICENSE` file is the authoritative source for the project's terms. This guide summarizes relevant requirements for contributors and is not a replacement for the license.

If a licensing question is not answered by `LICENSE`, open an issue before distributing a fork or modified version.