import { Search } from 'lucide-react';
import { useApp, useActions } from '../core/store';
import { isTauri, windowAction } from '../core/env';
import { Logo } from '../common/Logo';
import { MenuBar } from '../menus/MenuBar';

export function TitleBar() {
  const { state } = useApp();
  const actions = useActions();
  const tauri = isTauri();

  return (
    <header className="titlebar" data-tauri-drag-region>
      <div className="titlebar-brand">
        <Logo size={17} />
        <span className="brand-name">xref</span>
      </div>
      <MenuBar />
      <div className="titlebar-space" data-tauri-drag-region />
      <button type="button" className="title-search" onClick={() => actions.palette(true, '')} title="Search">
        <Search size={13} strokeWidth={2} />
        <span className="title-search-file">{state.binary?.name ?? 'No binary'}</span>
        <span className="title-search-text">Search symbols, strings, addresses</span>
        <kbd>Ctrl K</kbd>
      </button>
      <div className="titlebar-space" data-tauri-drag-region />
      {tauri && (
        <div className="window-controls">
          <button type="button" className="win-btn" aria-label="Minimize" onClick={() => windowAction('minimize')}>
            <svg width="10" height="10" viewBox="0 0 10 10"><path d="M0 5h10" stroke="currentColor" strokeWidth="1" /></svg>
          </button>
          <button type="button" className="win-btn" aria-label="Maximize" onClick={() => windowAction('maximize')}>
            <svg width="10" height="10" viewBox="0 0 10 10"><rect x="0.5" y="0.5" width="9" height="9" fill="none" stroke="currentColor" strokeWidth="1" /></svg>
          </button>
          <button type="button" className="win-btn close" aria-label="Close" onClick={() => windowAction('close')}>
            <svg width="10" height="10" viewBox="0 0 10 10"><path d="M0 0l10 10M10 0L0 10" stroke="currentColor" strokeWidth="1" /></svg>
          </button>
        </div>
      )}
    </header>
  );
}
