import { useState } from 'react';
import { Braces, FileCode, Play, Search, X } from 'lucide-react';
import { useActions, useApp } from '../core/store';
import type { BinaryView } from '../core/types';
import { addr, cx } from '../core/format';
import { SideHeader } from '../common/SideHeader';
import { EmptyState } from '../common/EmptyState';

export function SymbolList({ bin }: { bin: BinaryView }) {
  const { state } = useApp();
  const actions = useActions();
  const [query, setQuery] = useState('');
  const activeTab = state.tabs.find(tab => tab.id === state.activeTab);
  const hexActive = activeTab?.kind === 'hex';
  const term = query.trim().toLowerCase();
  const shown = bin.symbols.filter(fn => !term || fn.name.toLowerCase().includes(term) || addr(fn.address).toLowerCase().includes(term));

  return (
    <div className="side-view">
      <SideHeader title="Symbols" count={bin.symbols.length} />
      <div className="side-search">
        <Search size={13} />
        <input value={query} onChange={event => setQuery(event.target.value)} placeholder="Filter symbols" spellCheck={false} aria-label="Filter symbols" />
        {query && <button type="button" onClick={() => setQuery('')} aria-label="Clear filter"><X size={12} /></button>}
      </div>
      <div className="side-list">
        {shown.map(fn => (
          <div key={`${fn.address}-${fn.name}`} className={cx('fn-row-wrap', hexActive && state.hexAddr === fn.address && 'active')}>
            <button type="button" className={cx('fn-row', hexActive && state.hexAddr === fn.address && 'active')} onClick={() => actions.hex(fn.address)} title={`${fn.name} at ${addr(fn.address)}`}>
              <span className={cx('fn-glyph', fn.isEntry && 'entry')}>{fn.isEntry ? <Play size={10} fill="currentColor" /> : 'ƒ'}</span>
              <span className="fn-name">{fn.name}</span>
              <span className="fn-addr">{addr(fn.address)}</span>
            </button>
            <button type="button" className="fn-code" onClick={() => actions.pseudo(fn.address)} title={`Open pseudocode for ${fn.name}`} aria-label={`Open pseudocode for ${fn.name}`}>
              <FileCode size={12} />
            </button>
          </div>
        ))}
        {bin.symbols.length === 0 && <EmptyState compact icon={Braces} title="No symbols" />}
        {bin.symbols.length > 0 && shown.length === 0 && <EmptyState compact icon={Search} title="No matching symbols" />}
      </div>
    </div>
  );
}
