import { Fragment, useEffect, useRef, useState, type KeyboardEvent } from 'react';
import { Binary, Braces, Cpu, FileCode, FolderOpen, LayoutDashboard, Layers, Package, PanelBottom, PanelLeft, Quote, Search, Settings, type LucideIcon } from 'lucide-react';
import { useActions, useApp } from '../core/store';
import { isMapped, pseudoAddress } from '../core/binary';
import { addr, cx, displayString } from '../core/format';

type Entry = {
  id: string;
  group: string;
  title: string;
  detail?: string;
  icon: LucideIcon;
  run: () => void;
};

export function CommandPalette() {
  const { state } = useApp();
  const actions = useActions();
  const [query, setQuery] = useState('');
  const [index, setIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const bin = state.binary;

  useEffect(() => {
    if (!state.paletteOpen) return;

    setQuery(state.paletteSeed);
    setIndex(0);

    const frame = requestAnimationFrame(() => {
      inputRef.current?.focus();
      inputRef.current?.select();
    });

    return () => cancelAnimationFrame(frame);
  }, [state.paletteOpen, state.paletteSeed]);

  useEffect(() => {
    if (!state.paletteOpen || !bin || state.functionsLoaded || state.functionsLoading || state.functionsError) return;

    actions.functions(bin.path, bin.hash);
  }, [state.paletteOpen, state.functionsLoaded, state.functionsLoading, state.functionsError, bin, actions]);

  useEffect(() => {
    if (!state.paletteOpen) return;

    const onKey = (event: globalThis.KeyboardEvent) => {
      if (event.key !== 'Escape' || event.defaultPrevented) return;

      event.preventDefault();
      actions.palette(false);
    };

    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [state.paletteOpen, actions]);

  const activeTab = state.tabs.find(tab => tab.id === state.activeTab);
  const pseudoAddr = bin ? pseudoAddress(bin, state.functions, activeTab, state.hexAddr) : undefined;
  const disasmAddr = bin ? (activeTab?.kind === 'disasm' && activeTab.address != null ? activeTab.address : pseudoAddr) : undefined;
  const commands: Entry[] = [
    { id: 'cmd-open', group: 'Commands', title: 'Open binary', detail: 'Ctrl+O', icon: FolderOpen, run: actions.openBinary },
    ...(bin ? [
      { id: 'cmd-overview', group: 'Commands', title: 'Open overview', icon: LayoutDashboard, run: actions.overview },
      { id: 'cmd-hex', group: 'Commands', title: 'Open hex view', icon: Binary, run: () => actions.hex(isMapped(bin, state.hexAddr) ? state.hexAddr : bin.entry || bin.rangeStart) },
      { id: 'cmd-pseudo', group: 'Commands', title: 'Open pseudocode', icon: FileCode, run: () => { if (pseudoAddr != null) actions.pseudo(pseudoAddr); } },
      { id: 'cmd-disasm', group: 'Commands', title: 'Open disassembly', icon: Cpu, run: () => { if (disasmAddr != null) actions.disasm(disasmAddr); } },
      { id: 'cmd-symbols', group: 'Commands', title: 'Show symbols', icon: Braces, run: () => actions.activity('symbols') },
      { id: 'cmd-pseudo-list', group: 'Commands', title: 'Show pseudocode functions', icon: FileCode, run: () => actions.activity('pseudocode') },
      { id: 'cmd-strings', group: 'Commands', title: 'Show strings', icon: Quote, run: () => actions.activity('strings') },
      { id: 'cmd-sections', group: 'Commands', title: 'Show sections', icon: Layers, run: () => actions.activity('sections') },
      { id: 'cmd-imports', group: 'Commands', title: 'Show imports', icon: Package, run: () => actions.activity('imports') },
      { id: 'cmd-search', group: 'Commands', title: 'Show search', icon: Search, run: () => actions.activity('search') },
    ] : []),
    { id: 'cmd-sidebar', group: 'Commands', title: 'Toggle side bar', detail: 'Ctrl+B', icon: PanelLeft, run: actions.sidebar },
    { id: 'cmd-panel', group: 'Commands', title: 'Toggle bottom panel', detail: 'Ctrl+J', icon: PanelBottom, run: actions.panel },
    { id: 'cmd-settings', group: 'Commands', title: 'Open settings', icon: Settings, run: () => actions.settings(true) },
  ];

  const commandsOnly = query.startsWith('>');
  const term = (commandsOnly ? query.slice(1) : query).trim().toLowerCase();
  const matches = <T,>(items: T[], text: (item: T) => string) => items.filter(item => !term || text(item).toLowerCase().includes(term));
  const entries: Entry[] = [];

  if (!commandsOnly && bin) {
    matches(bin.symbols, fn => `${fn.name} ${addr(fn.address)}`).slice(0, term ? 6 : 4).forEach(fn => {
      entries.push({ id: `fn-${fn.address}-${fn.name}`, group: 'Symbols', title: fn.name, detail: addr(fn.address), icon: Braces, run: () => actions.hex(fn.address) });
    });
    matches(state.functions, fn => `${fn.name} ${addr(fn.address)}`).slice(0, term ? 5 : 0).forEach(fn => {
      entries.push({ id: `pseudo-fn-${fn.address}`, group: 'Pseudocode', title: fn.name, detail: addr(fn.address), icon: FileCode, run: () => actions.pseudo(fn.address) });
    });
    matches(bin.strings, item => `${item.value} ${addr(item.address)}`).slice(0, term ? 5 : 3).forEach(item => {
      entries.push({ id: `str-${item.address}`, group: 'Strings', title: displayString(item.value), detail: addr(item.address), icon: Quote, run: () => actions.hex(item.address) });
    });
    matches(bin.imports, item => `${item.name} ${item.module}`).slice(0, term ? 4 : 2).forEach(item => {
      entries.push({ id: `imp-${item.address}-${item.name}`, group: 'Imports', title: item.name, detail: item.module, icon: Package, run: () => actions.hex(item.address) });
    });
  }

  matches(commands, item => `${item.title} ${item.detail ?? ''}`).slice(0, commandsOnly ? 12 : term ? 6 : 4).forEach(item => entries.push(item));

  const active = Math.min(index, Math.max(0, entries.length - 1));

  useEffect(() => {
    const el = listRef.current?.querySelector('.palette-item.active') as HTMLElement | null;

    el?.scrollIntoView({ block: 'nearest' });
  }, [active, query, state.paletteOpen]);

  if (!state.paletteOpen) return null;

  const close = () => actions.palette(false);
  const run = (entry: Entry | undefined) => {
    if (!entry) return;
    close();
    entry.run();
  };

  const move = (delta: number) => {
    if (!entries.length) return;
    setIndex(Math.min(entries.length - 1, Math.max(0, active + delta)));
  };

  const onKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      move(1);
    } else if (event.key === 'ArrowUp') {
      event.preventDefault();
      move(-1);
    } else if (event.key === 'Enter') {
      event.preventDefault();
      run(entries[active]);
    } else if (event.key === 'Escape') {
      event.preventDefault();
      close();
    }
  };

  return (
    <div className="palette-backdrop" onMouseDown={event => { if (event.target === event.currentTarget) close(); }}>
      <div className="palette" role="dialog" aria-modal="true" aria-label="Command palette">
        <div className="palette-input">
          <Search size={15} />
          <input
            ref={inputRef}
            value={query}
            onChange={event => { setQuery(event.target.value); setIndex(0); }}
            onKeyDown={onKeyDown}
            placeholder="Search or type > for commands"
            spellCheck={false}
            aria-label="Search symbols, strings, imports or commands"
          />
          <kbd>Esc</kbd>
        </div>
        <div className="palette-list" ref={listRef}>
          {entries.map((entry, itemIndex) => {
            const Icon = entry.icon;
            const showGroup = itemIndex === 0 || entries[itemIndex - 1].group !== entry.group;

            return (
              <Fragment key={entry.id}>
                {showGroup && <div className="palette-group">{entry.group}</div>}
                <button
                  type="button"
                  className={cx('palette-item', itemIndex === active && 'active')}
                  onMouseEnter={() => setIndex(itemIndex)}
                  onClick={() => run(entry)}
                >
                  <span className="palette-icon"><Icon size={15} strokeWidth={1.8} /></span>
                  <span className="palette-title">{entry.title}</span>
                  {entry.detail && <span className="palette-detail mono">{entry.detail}</span>}
                </button>
              </Fragment>
            );
          })}
          {entries.length === 0 && <div className="palette-empty">No results</div>}
        </div>
      </div>
    </div>
  );
}
