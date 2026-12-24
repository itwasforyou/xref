import { useState } from 'react';
import { Binary, Braces, Layers, Package, Quote, Search, X } from 'lucide-react';
import { useActions } from '../core/store';
import type { BinaryView } from '../core/types';
import { isMapped } from '../core/binary';
import { addr, displayString, parseAddress } from '../core/format';
import { SideHeader } from '../common/SideHeader';
import { EmptyState } from '../common/EmptyState';

export function SearchView({ bin }: { bin: BinaryView }) {
  const actions = useActions();
  const [query, setQuery] = useState('');
  const term = query.trim().toLowerCase();
  const address = parseAddress(query);
  const goAddr = address != null && isMapped(bin, address) ? address : null;
  const fns = term ? bin.symbols.filter(fn => fn.name.toLowerCase().includes(term) || addr(fn.address).toLowerCase().includes(term)).slice(0, 6) : [];
  const strs = term ? bin.strings.filter(item => item.value.toLowerCase().includes(term) || addr(item.address).toLowerCase().includes(term)).slice(0, 6) : [];
  const imps = term ? bin.imports.filter(item => item.name.toLowerCase().includes(term) || item.module.toLowerCase().includes(term)).slice(0, 6) : [];
  const secs = term ? bin.sections.filter(sec => sec.name.toLowerCase().includes(term) || addr(sec.address).toLowerCase().includes(term)).slice(0, 4) : [];
  const none = !!term && goAddr == null && !fns.length && !strs.length && !imps.length && !secs.length;

  return (
    <div className="side-view">
      <SideHeader title="Search" />
      <div className="side-search">
        <Search size={13} />
        <input autoFocus value={query} onChange={event => setQuery(event.target.value)} placeholder="Filter symbols, strings, imports" spellCheck={false} aria-label="Search the binary" />
        {query && <button type="button" onClick={() => setQuery('')} aria-label="Clear search"><X size={12} /></button>}
      </div>
      <div className="side-list">
        {goAddr != null && (
          <button type="button" className="search-row" onClick={() => actions.hex(goAddr)}>
            <Binary size={14} />
            <span className="search-main">
              <span className="search-title">Go to <span className="mono">{addr(goAddr)}</span></span>
            </span>
          </button>
        )}
        {secs.length > 0 && (
          <>
            <div className="search-group">Sections</div>
            {secs.map(sec => (
              <button key={`${sec.name}-${sec.address}`} type="button" className="search-row" onClick={() => actions.hex(sec.address)}>
                <Layers size={14} />
                <span className="search-main">
                  <span className="search-title mono">{sec.name}</span>
                  <span className="search-sub mono">{addr(sec.address)}</span>
                </span>
              </button>
            ))}
          </>
        )}
        {fns.length > 0 && (
          <>
            <div className="search-group">Symbols</div>
            {fns.map(fn => (
              <button key={`${fn.address}-${fn.name}`} type="button" className="search-row" onClick={() => actions.hex(fn.address)}>
                <Braces size={14} />
                <span className="search-main">
                  <span className="search-title mono">{fn.name}</span>
                  <span className="search-sub mono">{addr(fn.address)}</span>
                </span>
              </button>
            ))}
          </>
        )}
        {strs.length > 0 && (
          <>
            <div className="search-group">Strings</div>
            {strs.map(item => (
              <button key={item.address} type="button" className="search-row" onClick={() => actions.hex(item.address)}>
                <Quote size={14} />
                <span className="search-main">
                  <span className="search-title ellipsis">{displayString(item.value)}</span>
                  <span className="search-sub mono">{addr(item.address)}</span>
                </span>
              </button>
            ))}
          </>
        )}
        {imps.length > 0 && (
          <>
            <div className="search-group">Imports</div>
            {imps.map(item => (
              <button key={`${item.address}-${item.name}`} type="button" className="search-row" onClick={() => actions.hex(item.address)}>
                <Package size={14} />
                <span className="search-main">
                  <span className="search-title mono">{item.name}</span>
                  <span className="search-sub">{item.module} {addr(item.address)}</span>
                </span>
              </button>
            ))}
          </>
        )}
        {none && <EmptyState compact icon={Search} title="No results" />}
      </div>
    </div>
  );
}
