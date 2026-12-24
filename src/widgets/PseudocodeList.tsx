import { useEffect, useMemo, useState } from 'react';
import { FileCode, Play, RefreshCw, Search, X } from 'lucide-react';
import { useActions, useApp } from '../core/store';
import type { BinaryView } from '../core/types';
import { addr, cx } from '../core/format';
import { SideHeader } from '../common/SideHeader';
import { EmptyState } from '../common/EmptyState';

export function PseudocodeList({ bin }: { bin: BinaryView }) {
  const { state } = useApp();
  const actions = useActions();
  const [query, setQuery] = useState('');
  const activeTab = state.tabs.find(tab => tab.id === state.activeTab);
  const activeAddr = activeTab?.kind === 'pseudo' ? activeTab.address : undefined;
  const list = useMemo(
    () => [...state.functions].sort((a, b) => Number(b.isEntry) - Number(a.isEntry) || a.address - b.address),
    [state.functions],
  );
  const term = query.trim().toLowerCase();
  const shown = list.filter(fn =>
    !term ||
    fn.name.toLowerCase().includes(term) ||
    addr(fn.address).toLowerCase().includes(term) ||
    fn.signature.toLowerCase().includes(term),
  );

  useEffect(() => {
    if (state.functionsLoaded || state.functionsLoading || state.functionsError) return;

    actions.functions(bin.path, bin.hash);
  }, [state.functionsLoaded, state.functionsLoading, state.functionsError, bin.path, bin.hash, actions]);

  return (
    <div className="side-view">
      <SideHeader title="Pseudocode" count={list.length} />
      <div className="side-search">
        <Search size={13} />
        <input value={query} onChange={event => setQuery(event.target.value)} placeholder="Filter functions" spellCheck={false} aria-label="Filter functions" />
        {query && <button type="button" onClick={() => setQuery('')} aria-label="Clear filter"><X size={12} /></button>}
      </div>
      <div className="side-list">
        {shown.map(fn => (
          <button
            key={`${fn.address}-${fn.name}`}
            type="button"
            className={cx('fn-row', activeAddr === fn.address && 'active')}
            onClick={() => actions.pseudo(fn.address)}
            title={fn.signature || `${fn.name} at ${addr(fn.address)}`}
          >
            <span className={cx('fn-glyph', fn.isEntry && 'entry')}>{fn.isEntry ? <Play size={10} fill="currentColor" /> : 'ƒ'}</span>
            <span className="fn-name">{fn.name}</span>
            <span className="fn-addr">{addr(fn.address)}</span>
          </button>
        ))}
        {list.length === 0 && state.functionsError && (
          <EmptyState
            compact
            icon={FileCode}
            title="Could not analyze functions"
            action={<button type="button" className="btn btn-primary" onClick={() => actions.functions(bin.path, bin.hash)}><RefreshCw size={12} />Retry</button>}
          />
        )}
        {list.length === 0 && !state.functionsError && <EmptyState compact icon={FileCode} title={state.functionsLoading ? 'Analyzing functions…' : 'No functions found'} />}
        {list.length > 0 && shown.length === 0 && <EmptyState compact icon={Search} title="No matching functions" />}
      </div>
    </div>
  );
}
