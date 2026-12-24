import { createContext, useContext, useEffect, useMemo, useReducer, type Dispatch, type ReactNode } from 'react';
import type { Activity, BinaryView, FunctionItem, LogEntry, LogLevel, Tab, Theme, Toast } from './types';
import { timeNow } from './format';
import { copyText, isTauri } from './env';
import { listFunctions, loadBinary, pickBinary } from './backend';
import { functionLabel } from './binary';

export type State = {
  theme: Theme;
  activity: Activity;
  sidebarOpen: boolean;
  sidebarWidth: number;
  panelOpen: boolean;
  panelHeight: number;
  tabs: Tab[];
  activeTab: string;
  binary: BinaryView | null;
  functions: FunctionItem[];
  functionsLoading: boolean;
  functionsLoaded: boolean;
  functionsError: string | null;
  hexAddr: number;
  hexSeq: number;
  logs: LogEntry[];
  toasts: Toast[];
  paletteOpen: boolean;
  paletteSeed: string;
  settingsOpen: boolean;
  fontSize: number;
};

export type Action =
  | { type: 'activity'; activity: Activity }
  | { type: 'toggleSidebar' }
  | { type: 'sidebarWidth'; width: number }
  | { type: 'togglePanel' }
  | { type: 'panelHeight'; height: number }
  | { type: 'openOverview' }
  | { type: 'openHex'; address: number }
  | { type: 'openPseudo'; address: number }
  | { type: 'openDisasm'; address: number }
  | { type: 'functionsStart' }
  | { type: 'functions'; path: string; hash: string; functions: FunctionItem[] }
  | { type: 'functionsError'; path: string; hash: string; error: string }
  | { type: 'hexSelect'; address: number }
  | { type: 'loaded'; view: BinaryView }
  | { type: 'activateTab'; id: string }
  | { type: 'closeTab'; id: string }
  | { type: 'cycleTab'; delta: number }
  | { type: 'palette'; open: boolean; seed?: string }
  | { type: 'settings'; open: boolean }
  | { type: 'theme'; theme: Theme }
  | { type: 'fontSize'; size: number }
  | { type: 'log'; text: string; level?: LogLevel }
  | { type: 'clearLogs' }
  | { type: 'toast'; text: string; tone?: 'ok' | 'warn' }
  | { type: 'dismissToast'; id: number };

const prefsKey = 'xref.prefs.v2';

type Prefs = Pick<State, 'theme' | 'activity' | 'sidebarOpen' | 'sidebarWidth' | 'panelOpen' | 'panelHeight' | 'fontSize'>;

const loadPrefs = (): Partial<Prefs> => {
  try {
    return JSON.parse(localStorage.getItem(prefsKey) ?? '{}') as Partial<Prefs>;
  } catch {
    return {};
  }
};

let toastSeq = 0;

const clampPref = (value: unknown, fallback: number, min: number, max: number) =>
  typeof value === 'number' && Number.isFinite(value) ? Math.min(max, Math.max(min, value)) : fallback;

const actIds: Activity[] = ['symbols', 'strings', 'sections', 'imports', 'search', 'pseudocode'];

const overviewTab: Tab = { id: 'overview', kind: 'overview', pinned: true };

const initialState = (): State => {
  const prefs = loadPrefs();

  return {
    theme: prefs.theme === 'light' ? 'light' : 'dark',
    activity: actIds.includes(prefs.activity as Activity) ? prefs.activity! : 'symbols',
    sidebarOpen: typeof prefs.sidebarOpen === 'boolean' ? prefs.sidebarOpen : true,
    sidebarWidth: clampPref(prefs.sidebarWidth, 240, 220, 440),
    panelOpen: typeof prefs.panelOpen === 'boolean' ? prefs.panelOpen : true,
    panelHeight: clampPref(prefs.panelHeight, 184, 120, 380),
    tabs: [],
    activeTab: '',
    binary: null,
    functions: [],
    functionsLoading: false,
    functionsLoaded: false,
    functionsError: null,
    hexAddr: 0,
    hexSeq: 0,
    logs: [],
    toasts: [],
    paletteOpen: false,
    paletteSeed: '',
    settingsOpen: false,
    fontSize: clampPref(prefs.fontSize, 12.5, 10.5, 16),
  };
};

const withTab = (state: State, tab: Tab, extra: Partial<State> = {}): State => {
  const exists = state.tabs.some(item => item.id === tab.id);
  const tabs = exists ? state.tabs : [...state.tabs, tab];

  return { ...state, tabs, activeTab: tab.id, paletteOpen: false, ...extra };
};

const reducer = (state: State, action: Action): State => {
  switch (action.type) {
    case 'activity':
      return { ...state, activity: action.activity, sidebarOpen: true };

    case 'toggleSidebar':
      return { ...state, sidebarOpen: !state.sidebarOpen };

    case 'sidebarWidth':
      return { ...state, sidebarWidth: Math.min(440, Math.max(220, action.width)) };

    case 'togglePanel':
      return { ...state, panelOpen: !state.panelOpen };

    case 'panelHeight':
      return { ...state, panelHeight: Math.min(380, Math.max(120, action.height)), panelOpen: true };

    case 'openOverview':
      if (!state.binary) return state;
      return withTab(state, overviewTab);

    case 'openHex':
      if (!state.binary) return state;
      return withTab(state, { id: 'hex', kind: 'hex' }, { hexAddr: action.address, hexSeq: state.hexSeq + 1 });

    case 'openPseudo': {
      if (!state.binary) return state;
      const title = functionLabel(state.functions, action.address);

      return withTab(state, { id: `pseudo-${action.address}`, kind: 'pseudo', address: action.address, title });
    }

    case 'openDisasm': {
      if (!state.binary) return state;
      const title = functionLabel(state.functions, action.address);

      return withTab(state, { id: `disasm-${action.address}`, kind: 'disasm', address: action.address, title });
    }

    case 'functionsStart':
      return { ...state, functionsLoading: true, functionsError: null };

    case 'functions':
      if (!state.binary || state.binary.path !== action.path || state.binary.hash !== action.hash) return state;
      return { ...state, functions: action.functions, functionsLoading: false, functionsLoaded: true, functionsError: null };

    case 'functionsError':
      if (!state.binary || state.binary.path !== action.path || state.binary.hash !== action.hash) return state;
      return { ...state, functions: [], functionsLoading: false, functionsLoaded: false, functionsError: action.error };

    case 'hexSelect':
      return { ...state, hexAddr: action.address };

    case 'loaded': {
      const { view } = action;
      const time = timeNow();

      return {
        ...state,
        binary: view,
        functions: [],
        functionsLoading: false,
        functionsLoaded: false,
        functionsError: null,
        tabs: [overviewTab],
        activeTab: 'overview',
        hexAddr: view.entry || view.rangeStart,
        hexSeq: state.hexSeq + 1,
        paletteOpen: false,
        logs: [...state.logs, { time, level: 'ok', text: `loaded ${view.name} (${view.format}, ${view.arch})` }],
      };
    }

    case 'activateTab': {
      const tab = state.tabs.find(item => item.id === action.id);

      if (!tab) return state;
      if (tab.kind === 'hex') return { ...state, activeTab: tab.id, hexSeq: state.hexSeq + 1 };
      return { ...state, activeTab: tab.id };
    }

    case 'closeTab': {
      const index = state.tabs.findIndex(item => item.id === action.id);
      const tab = state.tabs[index];

      if (!tab || tab.pinned) return state;

      const tabs = state.tabs.filter(item => item.id !== action.id);

      if (state.activeTab !== action.id) return { ...state, tabs };

      const next = tabs[Math.min(index, tabs.length - 1)];
      const nextId = next?.id ?? 'overview';

      return { ...state, tabs, activeTab: nextId };
    }

    case 'cycleTab': {
      if (state.tabs.length < 2) return state;

      const index = state.tabs.findIndex(item => item.id === state.activeTab);
      const next = state.tabs[(index + action.delta + state.tabs.length) % state.tabs.length];

      if (!next) return state;
      return { ...state, activeTab: next.id };
    }

    case 'palette':
      return { ...state, paletteOpen: action.open, paletteSeed: action.seed ?? '' };

    case 'settings':
      return { ...state, settingsOpen: action.open };

    case 'theme':
      return { ...state, theme: action.theme };

    case 'fontSize':
      return { ...state, fontSize: Math.min(16, Math.max(10.5, Math.round(action.size * 2) / 2)) };

    case 'log':
      return { ...state, logs: [...state.logs, { time: timeNow(), level: action.level ?? 'info', text: action.text }] };

    case 'clearLogs':
      return { ...state, logs: [] };

    case 'toast':
      return { ...state, toasts: [...state.toasts.slice(-3), { id: ++toastSeq, text: action.text, tone: action.tone ?? 'ok' }] };

    case 'dismissToast':
      return { ...state, toasts: state.toasts.filter(item => item.id !== action.id) };

    default:
      return state;
  }
};

type Store = {
  state: State;
  dispatch: Dispatch<Action>;
};

const StoreContext = createContext<Store | null>(null);

export function AppProvider({ children }: { children: ReactNode }) {
  const [state, dispatch] = useReducer(reducer, undefined, initialState);

  useEffect(() => {
    document.documentElement.dataset.theme = state.theme;
  }, [state.theme]);

  useEffect(() => {
    const prefs: Prefs = {
      theme: state.theme,
      activity: state.activity,
      sidebarOpen: state.sidebarOpen,
      sidebarWidth: state.sidebarWidth,
      panelOpen: state.panelOpen,
      panelHeight: state.panelHeight,
      fontSize: state.fontSize,
    };

    try {
      localStorage.setItem(prefsKey, JSON.stringify(prefs));
    } catch {
      return;
    }
  }, [state.theme, state.activity, state.sidebarOpen, state.sidebarWidth, state.panelOpen, state.panelHeight, state.fontSize]);

  const value = useMemo(() => ({ state, dispatch }), [state]);

  return <StoreContext.Provider value={value}>{children}</StoreContext.Provider>;
}

export const useApp = () => {
  const store = useContext(StoreContext);

  if (!store) throw new Error('useApp must be used inside AppProvider');
  return store;
};

const errorText = (err: unknown) => (err instanceof Error ? err.message : String(err));

export const useActions = () => {
  const { dispatch } = useApp();

  return useMemo(() => {
    const fail = (prefix: string, err: unknown) => {
      const text = errorText(err);

      dispatch({ type: 'toast', text: `${prefix}: ${text}`, tone: 'warn' });
      dispatch({ type: 'log', text: `${prefix.toLowerCase()}: ${text}`, level: 'warn' });
    };

    const openPath = async (path: string) => {
      try {
        const view = await loadBinary(path);

        dispatch({ type: 'loaded', view });
      } catch (err) {
        fail('Could not open binary', err);
      }
    };

    const openBinary = async () => {
      if (!isTauri()) {
        dispatch({ type: 'toast', text: 'Open binary is available in the desktop app' });
        return;
      }

      try {
        const path = await pickBinary();

        if (path) await openPath(path);
      } catch (err) {
        fail('Could not open binary', err);
      }
    };

    return {
      overview: () => dispatch({ type: 'openOverview' }),
      hex: (address: number) => dispatch({ type: 'openHex', address }),
      pseudo: (address: number) => dispatch({ type: 'openPseudo', address }),
      disasm: (address: number) => dispatch({ type: 'openDisasm', address }),
      hexSelect: (address: number) => dispatch({ type: 'hexSelect', address }),
      activity: (activity: Activity) => dispatch({ type: 'activity', activity }),
      sidebar: () => dispatch({ type: 'toggleSidebar' }),
      panel: () => dispatch({ type: 'togglePanel' }),
      tab: (id: string) => dispatch({ type: 'activateTab', id }),
      close: (id: string) => dispatch({ type: 'closeTab', id }),
      cycle: (delta: number) => dispatch({ type: 'cycleTab', delta }),
      palette: (open: boolean, seed?: string) => dispatch({ type: 'palette', open, seed }),
      settings: (open: boolean) => dispatch({ type: 'settings', open }),
      log: (text: string, level: LogLevel = 'info') => dispatch({ type: 'log', text, level }),
      toast: (text: string, tone?: 'ok' | 'warn') => dispatch({ type: 'toast', text, tone }),
      copy: async (text: string, label: string) => {
        const ok = await copyText(text);

        dispatch({ type: 'toast', text: ok ? `${label} copied` : 'Copy failed' });
        dispatch({ type: 'log', text: ok ? `copied ${label.toLowerCase()}` : 'clipboard copy failed', level: ok ? 'info' : 'warn' });
      },
      functions: (path: string, hash: string) => {
        dispatch({ type: 'functionsStart' });
        listFunctions(path, hash)
          .then(functions => dispatch({ type: 'functions', path, hash, functions }))
          .catch(err => {
            dispatch({ type: 'functionsError', path, hash, error: errorText(err) });
            fail('Could not analyze functions', err);
          });
      },
      openBinary,
      openPath,
    };
  }, [dispatch]);
};
