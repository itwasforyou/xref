import { useState } from 'react';
import { ChevronDown, ChevronRight, Package } from 'lucide-react';
import { useApp, useActions } from '../core/store';
import type { BinaryView } from '../core/types';
import { importsOf } from '../core/binary';
import { addr, cx } from '../core/format';
import { SideHeader } from '../common/SideHeader';

export function ImportList({ bin }: { bin: BinaryView }) {
  const { state } = useApp();
  const actions = useActions();
  const [closed, setClosed] = useState<Record<string, boolean>>({});
  const toggle = (module: string) => setClosed(prev => ({ ...prev, [module]: !prev[module] }));
  const activeTab = state.tabs.find(tab => tab.id === state.activeTab);
  const hexActive = activeTab?.kind === 'hex';
  const modules = [...new Set([...bin.libraries, ...bin.imports.map(imp => imp.module)])];

  return (
    <div className="side-view">
      <SideHeader title="Imports" count={bin.imports.length} />
      <div className="side-list imp-list">
        {modules.map(module => {
          const items = importsOf(bin, module);
          const open = !closed[module];

          return (
            <div key={module} className="imp-group">
              <button type="button" className="imp-module" onClick={() => toggle(module)} aria-expanded={open}>
                {open ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                <span className="imp-module-name">{module}</span>
                <span className="imp-module-count">{items.length}</span>
              </button>
              {open && items.map(item => (
                <button
                  key={`${item.address}-${item.name}`}
                  type="button"
                  className={cx('imp-row', hexActive && state.hexAddr === item.address && 'active')}
                  onClick={() => actions.hex(item.address)}
                  title={`${item.name} at ${addr(item.address)}`}
                >
                  <span className="imp-name">{item.name}</span>
                  <span className="imp-addr mono">{addr(item.address)}</span>
                </button>
              ))}
            </div>
          );
        })}
        {bin.imports.length === 0 && (
          <div className="imp-empty">
            <Package size={15} />
            <span>No imports</span>
          </div>
        )}
        <div className="imp-group">
          <div className="imp-module static">
            <ChevronDown size={13} />
            <span className="imp-module-name">Exports</span>
            <span className="imp-module-count">{bin.exports.length}</span>
          </div>
          {bin.exports.map(item => (
            <button
              key={`${item.address}-${item.name}`}
              type="button"
              className={cx('imp-row', hexActive && state.hexAddr === item.address && 'active')}
              onClick={() => actions.hex(item.address)}
              title={item.forward ? `${item.name} forwarded to ${item.forward}` : `${item.name} at ${addr(item.address)}`}
            >
              <span className="imp-name">{item.name}</span>
              <span className="imp-addr mono">{addr(item.address)}</span>
            </button>
          ))}
          {bin.exports.length === 0 && <div className="imp-none">No exports</div>}
        </div>
      </div>
      <div className="side-foot"><span>{modules.length} libraries</span><span>{bin.imports.length} imports</span></div>
    </div>
  );
}
