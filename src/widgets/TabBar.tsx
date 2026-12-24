import { useEffect, useRef } from 'react';
import { Binary, Cpu, FileCode, LayoutDashboard, X, type LucideIcon } from 'lucide-react';
import { useActions, useApp } from '../core/store';
import type { FunctionItem, Tab } from '../core/types';
import { cx } from '../core/format';
import { functionAt, functionLabel } from '../core/binary';

const tabMeta = (tab: Tab, functions: FunctionItem[]): { title: string; icon: LucideIcon; hint: string } => {
  if (tab.kind === 'hex') return { title: 'Hex', icon: Binary, hint: 'Hex view' };
  if (tab.kind === 'pseudo') {
    const title = tab.address != null ? functionLabel(functions, tab.address, tab.title || 'Pseudocode') : tab.title || 'Pseudocode';
    return { title, icon: FileCode, hint: 'Pseudocode view' };
  }
  if (tab.kind === 'disasm') {
    const fn = tab.address != null ? functionAt(functions, tab.address) : undefined;
    const title = fn ? fn.demangled || fn.name : tab.title || 'Disassembly';
    return { title, icon: Cpu, hint: 'Disassembly view' };
  }
  return { title: 'Overview', icon: LayoutDashboard, hint: 'Binary overview' };
};

export function TabBar() {
  const { state } = useApp();
  const actions = useActions();
  const stripRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const strip = stripRef.current;
    const active = strip?.querySelector<HTMLElement>('.tab.active');

    if (!strip || !active) return;

    const stripBox = strip.getBoundingClientRect();
    const activeBox = active.getBoundingClientRect();

    if (activeBox.left < stripBox.left) strip.scrollLeft -= stripBox.left - activeBox.left + 12;
    else if (activeBox.right > stripBox.right) strip.scrollLeft += activeBox.right - stripBox.right + 12;
  }, [state.activeTab, state.tabs.length]);

  return (
    <div className="tabbar" role="tablist" aria-label="Open views">
      <div className="tabs" ref={stripRef}>
        {state.tabs.map(tab => {
          const meta = tabMeta(tab, state.functions);
          const Icon = meta.icon;
          const active = tab.id === state.activeTab;

          return (
            <div
              key={tab.id}
              role="tab"
              aria-selected={active}
              tabIndex={0}
              title={meta.hint}
              className={cx('tab', active && 'active', `tab-${tab.kind}`)}
              onClick={() => actions.tab(tab.id)}
              onKeyDown={event => { if (event.key === 'Enter') actions.tab(tab.id); }}
              onMouseDown={event => {
                if (event.button === 1 && !tab.pinned) {
                  event.preventDefault();
                  actions.close(tab.id);
                }
              }}
            >
              <Icon size={14} strokeWidth={1.8} className="tab-icon" />
              <span className="tab-title">{meta.title}</span>
              {!tab.pinned && (
                <button type="button" className="tab-close" aria-label={`Close ${meta.title}`} onClick={event => { event.stopPropagation(); actions.close(tab.id); }}>
                  <X size={13} />
                </button>
              )}
            </div>
          );
        })}
      </div>
      <div className="tabbar-fill" data-tauri-drag-region />
    </div>
  );
}
