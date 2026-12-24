import { Binary, Braces, CircleDot, Cpu, FileCode, FolderOpen, Layers, LayoutDashboard, Package, PanelBottom, PanelLeft, Quote, Search, Settings, X } from 'lucide-react';
import type { MenuItem } from '../core/types';
import { useActions, type State } from '../core/store';
import { isTauri, windowAction } from '../core/env';
import { isMapped, pseudoAddress } from '../core/binary';

export type MenuDef = {
  label: string;
  items: MenuItem[];
};

type Context = {
  state: State;
  actions: ReturnType<typeof useActions>;
};

export const buildMenus = ({ state, actions }: Context): MenuDef[] => {
  const tab = state.tabs.find(item => item.id === state.activeTab);
  const bin = state.binary;
  const tauri = isTauri();
  const hexTarget = bin ? (isMapped(bin, state.hexAddr) ? state.hexAddr : bin.entry || bin.rangeStart) : 0;
  const pseudoAddr = bin ? pseudoAddress(bin, state.functions, tab, state.hexAddr) : undefined;
  const disasmAddr = bin ? (tab?.kind === 'disasm' && tab.address != null ? tab.address : pseudoAddr) : undefined;

  return [
    {
      label: 'File',
      items: [
        { label: 'Open Binary…', icon: FolderOpen, shortcut: 'Ctrl+O', action: actions.openBinary },
        { divider: true },
        { label: 'Close Tab', icon: X, shortcut: 'Ctrl+W', disabled: !tab || !!tab.pinned, action: () => actions.close(state.activeTab) },
        { label: 'Exit xref', shortcut: 'Alt+F4', danger: true, disabled: !tauri, action: () => windowAction('close') },
      ],
    },
    {
      label: 'View',
      items: [
        { label: 'Overview', icon: LayoutDashboard, disabled: !bin, action: actions.overview },
        { label: 'Hex View', icon: Binary, disabled: !bin, action: () => actions.hex(hexTarget) },
        { label: 'Open Pseudocode', icon: FileCode, disabled: pseudoAddr == null, action: () => { if (pseudoAddr != null) actions.pseudo(pseudoAddr); } },
        { label: 'Disassembly', icon: Cpu, disabled: disasmAddr == null, action: () => { if (disasmAddr != null) actions.disasm(disasmAddr); } },
        { divider: true },
        { label: 'Toggle Side Bar', icon: PanelLeft, shortcut: 'Ctrl+B', action: actions.sidebar },
        { label: 'Toggle Panel', icon: PanelBottom, shortcut: 'Ctrl+J', action: actions.panel },
      ],
    },
    {
      label: 'Analysis',
      items: [
        { label: 'Symbols', icon: Braces, disabled: !bin, action: () => actions.activity('symbols') },
        { label: 'Pseudocode', icon: FileCode, disabled: !bin, action: () => actions.activity('pseudocode') },
        { label: 'Strings', icon: Quote, disabled: !bin, action: () => actions.activity('strings') },
        { label: 'Sections', icon: Layers, disabled: !bin, action: () => actions.activity('sections') },
        { label: 'Imports', icon: Package, disabled: !bin, action: () => actions.activity('imports') },
        { label: 'Search', icon: Search, disabled: !bin, action: () => actions.activity('search') },
      ],
    },
    {
      label: 'Navigate',
      items: [
        { label: 'Search Everything…', icon: Search, shortcut: 'Ctrl+K', action: () => actions.palette(true, '') },
        { divider: true },
        { label: 'Next Tab', shortcut: 'Ctrl+Tab', disabled: state.tabs.length < 2, action: () => actions.cycle(1) },
        { label: 'Previous Tab', shortcut: 'Ctrl+Shift+Tab', disabled: state.tabs.length < 2, action: () => actions.cycle(-1) },
        { divider: true },
        { label: 'Entry Point', icon: CircleDot, disabled: !bin || !bin.entry, action: () => { if (bin) actions.hex(bin.entry); } },
      ],
    },
    {
      label: 'Help',
      items: [
        { label: 'Settings', icon: Settings, action: () => actions.settings(true) },
      ],
    },
  ];
};
