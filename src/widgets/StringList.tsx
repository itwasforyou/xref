import { useState } from 'react';
import { Quote, Search, X } from 'lucide-react';
import { useActions, useApp } from '../core/store';
import type { BinaryView } from '../core/types';
import { addr, cx, displayString } from '../core/format';
import { SideHeader } from '../common/SideHeader';
import { EmptyState } from '../common/EmptyState';

export function StringList({ bin }: { bin: BinaryView }) {
  const { state } = useApp();
  const actions = useActions();
  const [query, setQuery] = useState('');
  const activeTab = state.tabs.find(tab => tab.id === state.activeTab);
  const hexActive = activeTab?.kind === 'hex';
  const term = query.trim().toLowerCase();
  const shown = bin.strings.filter(item => !term || item.value.toLowerCase().includes(term) || addr(item.address).toLowerCase().includes(term));

  return (
    <div className="side-view">
      <SideHeader title="Strings" count={bin.strings.length} />
      <div className="side-search">
        <Search size={13} />
        <input value={query} onChange={event => setQuery(event.target.value)} placeholder="Filter strings" spellCheck={false} aria-label="Filter strings" />
        {query && <button type="button" onClick={() => setQuery('')} aria-label="Clear filter"><X size={12} /></button>}
      </div>
      <div className="side-list">
        {shown.map(item => (
          <button
            key={item.address}
            type="button"
            className={cx('str-row', hexActive && state.hexAddr === item.address && 'active')}
            onClick={() => actions.hex(item.address)}
            title={`${item.length} chars, ${item.section}, ${item.encoding}`}
          >
            <span className="str-value">{displayString(item.value)}</span>
            <span className="str-sub">{addr(item.address)}</span>
          </button>
        ))}
        {bin.strings.length === 0 && <EmptyState compact icon={Quote} title="No strings" />}
        {bin.strings.length > 0 && shown.length === 0 && <EmptyState compact icon={Search} title="No matching strings" />}
      </div>
    </div>
  );
}
