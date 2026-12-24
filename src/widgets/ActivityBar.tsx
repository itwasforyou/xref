import { Braces, FileCode, Layers, Package, Quote, Search, Settings, type LucideIcon } from 'lucide-react';
import { useActions, useApp } from '../core/store';
import type { Activity } from '../core/types';

const items: Array<{ id: Activity; icon: LucideIcon; label: string; key: string }> = [
  { id: 'symbols', icon: Braces, label: 'Symbols', key: 'Ctrl+1' },
  { id: 'strings', icon: Quote, label: 'Strings', key: 'Ctrl+2' },
  { id: 'sections', icon: Layers, label: 'Sections', key: 'Ctrl+3' },
  { id: 'imports', icon: Package, label: 'Imports', key: 'Ctrl+4' },
  { id: 'pseudocode', icon: FileCode, label: 'Pseudocode', key: 'Ctrl+6' },
  { id: 'search', icon: Search, label: 'Search', key: 'Ctrl+5' },
];

export function ActivityBar() {
  const { state, dispatch } = useApp();
  const actions = useActions();

  const pick = (item: (typeof items)[number]) => {
    if (state.activity === item.id && state.sidebarOpen) dispatch({ type: 'toggleSidebar' });
    else actions.activity(item.id);
  };

  return (
    <aside className="rail" aria-label="Activity bar">
      <div className="rail-group">
        {items.map(item => {
          const Icon = item.icon;
          const active = state.activity === item.id && state.sidebarOpen;

          return (
            <button key={item.id} type="button" className={`rail-btn ${active ? 'active' : ''}`} data-tip={`${item.label}  ${item.key}`} aria-label={item.label} onClick={() => pick(item)}>
              <Icon size={22} strokeWidth={1.5} />
            </button>
          );
        })}
      </div>
      <div className="rail-group rail-bottom">
        <button type="button" className="rail-btn" data-tip="Settings" aria-label="Settings" onClick={() => actions.settings(true)}>
          <Settings size={22} strokeWidth={1.5} />
        </button>
      </div>
    </aside>
  );
}
