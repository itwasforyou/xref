import type { BinaryView, DisasmPage, FunctionItem, PseudoResult, XrefResult } from './types';
import { isTauri } from './env';

const filters = [
  { name: 'Binaries', extensions: ['exe', 'dll', 'sys', 'so', 'dylib', 'bin', 'elf', 'o', 'efi', 'com'] },
  { name: 'All files', extensions: ['*'] },
];

export async function pickBinary(): Promise<string | null> {
  if (!isTauri()) return null;

  const { open } = await import('@tauri-apps/plugin-dialog');
  const picked = await open({ multiple: false, directory: false, filters });

  return typeof picked === 'string' ? picked : null;
}

const trimCache = <T,>(map: Map<string, T>, limit: number) => {
  while (map.size > limit) {
    const first = map.keys().next().value;

    if (first === undefined) break;
    map.delete(first);
  }
};

const sessionKey = (path: string, hash: string) => `${path}|${hash}`;
const functionsCache = new Map<string, Promise<FunctionItem[]>>();
const pseudoRequests = new Map<string, Promise<PseudoResult>>();
const pseudoValues = new Map<string, PseudoResult>();

const clearCaches = () => {
  functionsCache.clear();
  pseudoRequests.clear();
  pseudoValues.clear();
};

export async function loadBinary(path: string): Promise<BinaryView> {
  const { invoke } = await import('@tauri-apps/api/core');
  const view = await invoke<BinaryView>('load_binary', { path });

  clearCaches();
  return view;
}

// A count of 0 asks the backend for every instruction in the function.
export async function readDisasm(path: string, hash: string, address: number, count: number): Promise<DisasmPage> {
  const { invoke } = await import('@tauri-apps/api/core');

  return invoke<DisasmPage>('disasm', { address, count, path, hash });
}

export async function readXrefs(path: string, hash: string, address: number): Promise<XrefResult> {
  const { invoke } = await import('@tauri-apps/api/core');

  return invoke<XrefResult>('xrefs', { address, path, hash });
}

export async function readHex(address: number, length: number): Promise<Uint8Array> {
  const { invoke } = await import('@tauri-apps/api/core');
  const bytes = await invoke<number[]>('read_hex', { address, length });

  return Uint8Array.from(bytes);
}

export function listFunctions(path: string, hash: string): Promise<FunctionItem[]> {
  const key = sessionKey(path, hash);
  const cached = functionsCache.get(key);

  if (cached) return cached;

  const request = (async () => {
    const { invoke } = await import('@tauri-apps/api/core');

    return invoke<FunctionItem[]>('list_functions', { path, hash });
  })().catch(err => {
    functionsCache.delete(key);
    throw err;
  });

  functionsCache.set(key, request);
  trimCache(functionsCache, 4);
  return request;
}

const pseudoKey = (path: string, hash: string, address: number) => `${sessionKey(path, hash)}|${address}`;

export const cachedPseudo = (path: string, hash: string, address: number): PseudoResult | null =>
  pseudoValues.get(pseudoKey(path, hash, address)) ?? null;

export function decompileFunction(path: string, hash: string, address: number, refresh = false): Promise<PseudoResult> {
  const key = pseudoKey(path, hash, address);

  if (refresh) {
    pseudoRequests.delete(key);
    pseudoValues.delete(key);
  }

  const cached = pseudoRequests.get(key);

  if (cached) return cached;

  const request = (async () => {
    const { invoke } = await import('@tauri-apps/api/core');

    return invoke<PseudoResult>('decompile', { address, path, hash });
  })().then(value => {
    if (pseudoRequests.get(key) === request) {
      pseudoValues.set(key, value);
      trimCache(pseudoValues, 64);
    }

    return value;
  }).catch(err => {
    pseudoRequests.delete(key);
    pseudoValues.delete(key);
    throw err;
  });

  pseudoRequests.set(key, request);
  trimCache(pseudoRequests, 64);
  return request;
}

export async function onFileDrop(handler: (path: string) => void) {
  if (!isTauri()) return () => {};

  const { getCurrentWebviewWindow } = await import('@tauri-apps/api/webviewWindow');
  const unlisten = await getCurrentWebviewWindow().onDragDropEvent(event => {
    if (event.payload.type === 'drop' && event.payload.paths.length > 0) handler(event.payload.paths[0]);
  });

  return unlisten;
}
