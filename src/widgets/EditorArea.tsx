import { FolderOpen } from 'lucide-react';
import { useActions, useApp } from '../core/store';
import { Logo } from '../common/Logo';
import { TabBar } from './TabBar';
import { OverviewView } from './OverviewView';
import { HexView } from './HexView';
import { PseudocodeView } from './PseudocodeView';
import { DisassemblyView } from './DisassemblyView';

export function EditorArea() {
  const { state } = useApp();
  const actions = useActions();
  const active = state.tabs.find(tab => tab.id === state.activeTab);
  const bin = state.binary;

  if (!bin) {
    return (
      <div className="editor-wrap">
        <div className="editor">
          <div className="view-empty">
            <div className="welcome">
              <Logo size={44} />
              <div className="welcome-title">No binary open</div>
              <button type="button" className="btn btn-primary" onClick={actions.openBinary}><FolderOpen size={14} />Open binary</button>
            </div>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="editor-wrap">
      <TabBar />
      <div className="editor">
        {active?.kind === 'overview' && <OverviewView bin={bin} />}
        {active?.kind === 'hex' && <HexView bin={bin} />}
        {active?.kind === 'pseudo' && active.address != null && <PseudocodeView key={`${bin.path}:${active.address}`} bin={bin} address={active.address} />}
        {active?.kind === 'disasm' && active.address != null && <DisassemblyView key={`${bin.path}:${active.address}`} bin={bin} address={active.address} />}
      </div>
    </div>
  );
}
