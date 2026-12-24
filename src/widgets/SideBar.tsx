import { Braces, FileCode, FolderOpen, Layers, Package, Quote, Search, type LucideIcon } from 'lucide-react';
import { useActions, useApp } from '../core/store';
import type { Activity } from '../core/types';
import { EmptyState } from '../common/EmptyState';
import { SideHeader } from '../common/SideHeader';
import { SymbolList } from './SymbolList';
import { StringList } from './StringList';
import { SectionList } from './SectionList';
import { ImportList } from './ImportList';
import { SearchView } from './SearchView';
import { PseudocodeList } from './PseudocodeList';

const meta: Record<Activity, { title: string; icon: LucideIcon }> = {
  symbols: { title: 'Symbols', icon: Braces },
  strings: { title: 'Strings', icon: Quote },
  sections: { title: 'Sections', icon: Layers },
  imports: { title: 'Imports', icon: Package },
  search: { title: 'Search', icon: Search },
  pseudocode: { title: 'Pseudocode', icon: FileCode },
};

export function SideBar() {
  const { state } = useApp();
  const actions = useActions();

  if (!state.binary) {
    const item = meta[state.activity];

    return (
      <div className="side-view">
        <SideHeader title={item.title} />
        <div className="side-list">
          <EmptyState compact icon={FolderOpen} title="No binary open" action={<button type="button" className="btn btn-primary btn-sm" onClick={actions.openBinary}>Open binary</button>} />
        </div>
      </div>
    );
  }

  return (
    <>
      {state.activity === 'symbols' && <SymbolList bin={state.binary} />}
      {state.activity === 'strings' && <StringList bin={state.binary} />}
      {state.activity === 'sections' && <SectionList bin={state.binary} />}
      {state.activity === 'imports' && <ImportList bin={state.binary} />}
      {state.activity === 'search' && <SearchView bin={state.binary} />}
      {state.activity === 'pseudocode' && <PseudocodeList bin={state.binary} />}
    </>
  );
}
