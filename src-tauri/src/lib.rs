#![allow(non_snake_case, non_upper_case_globals, non_camel_case_types)]

use std::sync::{Arc, Mutex, MutexGuard};
use lib::analysis::decompile::DecompileOptions;
use lib::session::{BinaryView, Session};
use lib::util::types::{DisasmPage, FunctionSummary, PseudoResult, XrefResult};

struct AppState(Arc<Mutex<Option<Arc<Session>>>>);

fn lockState(slot: &Mutex<Option<Arc<Session>>>) -> MutexGuard<'_, Option<Arc<Session>>> {
    slot.lock().unwrap_or_else(|e| e.into_inner())
}

#[tauri::command]
async fn load_binary(path: String, state: tauri::State<'_, AppState>) -> Result<BinaryView, String> {
    let loaded = tauri::async_runtime::spawn_blocking(move || Session::open(&path)).await.map_err(|e| e.to_string())??;
    let view = loaded.view();
    let session = Arc::new(loaded);

    *lockState(&state.0) = Some(session);
    Ok(view)
}

#[tauri::command]
fn read_hex(address: u64, length: u32, state: tauri::State<'_, AppState>) -> Result<Vec<u8>, String> {
    let session = lockState(&state.0).clone().ok_or("No binary is loaded.")?;

    Ok(session.hex(address, length))
}

#[tauri::command]
async fn list_functions(path: String, hash: String, state: tauri::State<'_, AppState>) -> Result<Vec<FunctionSummary>, String> {
    let slot = state.0.clone();

    tauri::async_runtime::spawn_blocking(move || -> Result<Vec<FunctionSummary>, String> {
        let session = lockState(&slot).clone().ok_or("No binary is loaded.")?;

        if session.identity() != (path.as_str(), hash.as_str()) {
            return Err("The loaded binary changed.".into());
        }

        Ok(session.functionSummaries())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn decompile(address: u64, path: String, hash: String, state: tauri::State<'_, AppState>) -> Result<PseudoResult, String> {
    let slot = state.0.clone();

    tauri::async_runtime::spawn_blocking(move || -> Result<PseudoResult, String> {
        let session = lockState(&slot).clone().ok_or("No binary is loaded.")?;

        if session.identity() != (path.as_str(), hash.as_str()) {
            return Err("The loaded binary changed.".into());
        }

        let opts = DecompileOptions { maxTimeMs: 30_000, maxBlocks: 80_000, cancel: None };

        session.decompileWith(address, &opts).ok_or_else(|| format!("No function at {:#x}.", address))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn disasm(address: u64, count: u32, path: String, hash: String, state: tauri::State<'_, AppState>) -> Result<DisasmPage, String> {
    let slot = state.0.clone();

    tauri::async_runtime::spawn_blocking(move || -> Result<DisasmPage, String> {
        let session = lockState(&slot).clone().ok_or("No binary is loaded.")?;

        if session.identity() != (path.as_str(), hash.as_str()) {
            return Err("The loaded binary changed.".into());
        }

        // A count of zero asks for all instructions in the function.
        let count = if count == 0 { 1_000_000 } else { (count as usize).clamp(1, 4096) };

        Ok(session.disasm(address, count))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn xrefs(address: u64, path: String, hash: String, state: tauri::State<'_, AppState>) -> Result<XrefResult, String> {
    let slot = state.0.clone();

    tauri::async_runtime::spawn_blocking(move || -> Result<XrefResult, String> {
        let session = lockState(&slot).clone().ok_or("No binary is loaded.")?;

        if session.identity() != (path.as_str(), hash.as_str()) {
            return Err("The loaded binary changed.".into());
        }

        Ok(session.xrefs(address))
    })
    .await
    .map_err(|e| e.to_string())?
}

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState(Arc::new(Mutex::new(None))))
        .invoke_handler(tauri::generate_handler![load_binary, read_hex, list_functions, decompile, disasm, xrefs])
        .run(tauri::generate_context!())
        .expect("xref failed to start");
}
