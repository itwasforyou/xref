export const isTauri = () => typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;

export async function windowAction(action: 'minimize' | 'maximize' | 'close') {
  if (!isTauri()) return;

  const { getCurrentWindow } = await import('@tauri-apps/api/window');
  const win = getCurrentWindow();

  if (action === 'minimize') await win.minimize();
  else if (action === 'maximize') await win.toggleMaximize();
  else await win.close();
}

export async function copyText(text: string) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const area = document.createElement('textarea');

    area.value = text;
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();

    const ok = document.execCommand('copy');

    area.remove();
    return ok;
  }
}
