import { useEffect, type CSSProperties, type PointerEvent as ReactPointerEvent } from 'react';
import { AppProvider, useActions, useApp } from './core/store';
import type { Activity } from './core/types';
import { onFileDrop } from './core/backend';
import { TitleBar } from './widgets/TitleBar';
import { ActivityBar } from './widgets/ActivityBar';
import { SideBar } from './widgets/SideBar';
import { EditorArea } from './widgets/EditorArea';
import { BottomPanel } from './widgets/BottomPanel';
import { CommandPalette } from './widgets/CommandPalette';
import { SettingsDialog } from './dialogs/SettingsDialog';
import { Toasts } from './common/Toasts';

// ActivityBar shows Pseudocode before Search, but the feature shortcuts keep the original order.
const shortcutOrder: Activity[] = ['symbols', 'strings', 'sections', 'imports', 'search', 'pseudocode'];

function Shell() {
  const { state, dispatch } = useApp();
  const actions = useActions();

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (state.settingsOpen) return;

      const mod = event.ctrlKey || event.metaKey;
      const key = event.key.toLowerCase();

      if (mod && key === 'k') {
        event.preventDefault();
        actions.palette(!state.paletteOpen, '');
        return;
      }

      if (state.paletteOpen) return;

      if (mod && key === 'p') {
        event.preventDefault();
        actions.palette(true, '');
      } else if (mod && key === 'b') {
        event.preventDefault();
        actions.sidebar();
      } else if (mod && key === 'j') {
        event.preventDefault();
        actions.panel();
      } else if (mod && key === 'w') {
        event.preventDefault();
        actions.close(state.activeTab);
      } else if (mod && key === 'o') {
        event.preventDefault();
        actions.openBinary();
      } else if (mod && key >= '1' && key <= '6') {
        event.preventDefault();
        actions.activity(shortcutOrder[Number(key) - 1]);
      } else if (event.ctrlKey && event.key === 'Tab') {
        event.preventDefault();
        actions.cycle(event.shiftKey ? -1 : 1);
      }
    };

    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [state.settingsOpen, state.paletteOpen, state.activeTab, actions]);

  useEffect(() => {
    let alive = true;
    let unlisten: (() => void) | undefined;

    onFileDrop(path => actions.openPath(path)).then(stop => {
      if (alive) unlisten = stop;
      else stop();
    });

    return () => {
      alive = false;
      unlisten?.();
    };
  }, [actions]);

  const startResize = (axis: 'x' | 'y') => (event: ReactPointerEvent<HTMLDivElement>) => {
    event.preventDefault();

    const startX = event.clientX;
    const startY = event.clientY;
    const startW = state.sidebarWidth;
    const startH = state.panelHeight;

    const onMove = (ev: PointerEvent) => {
      if (axis === 'x') dispatch({ type: 'sidebarWidth', width: startW + ev.clientX - startX });
      else dispatch({ type: 'panelHeight', height: startH - (ev.clientY - startY) });
    };

    const onUp = () => {
      document.body.classList.remove('resizing');
      document.body.style.cursor = '';
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onUp);
    };

    document.body.classList.add('resizing');
    document.body.style.cursor = axis === 'x' ? 'col-resize' : 'row-resize';
    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onUp);
  };

  return (
    <div className="app" style={{ '--code-size': `${state.fontSize}px` } as CSSProperties}>
      <TitleBar />
      <div className="workbench">
        <ActivityBar />
        {state.sidebarOpen && (
          <>
            <aside className="sidebar" style={{ width: state.sidebarWidth }}>
              <SideBar />
            </aside>
            <div className="resizer-v" onPointerDown={startResize('x')} role="separator" aria-orientation="vertical" aria-label="Resize side bar" />
          </>
        )}
        <main className="main">
          <EditorArea />
          {state.panelOpen && <div className="resizer-h" onPointerDown={startResize('y')} role="separator" aria-orientation="horizontal" aria-label="Resize panel" />}
          {state.panelOpen && <BottomPanel />}
        </main>
      </div>
      <CommandPalette />
      <SettingsDialog />
      <Toasts />
    </div>
  );
}

export default function App() {
  return (
    <AppProvider>
      <Shell />
    </AppProvider>
  );
}
