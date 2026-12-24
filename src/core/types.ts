import type { LucideIcon } from 'lucide-react';

export type Theme = 'dark' | 'light';
export type Activity = 'symbols' | 'strings' | 'sections' | 'imports' | 'search' | 'pseudocode';
export type TabKind = 'overview' | 'hex' | 'pseudo' | 'disasm';
export type LogLevel = 'info' | 'ok' | 'warn';

export type Section = {
  name: string;
  kind: string;
  address: number;
  size: number;
  offset: number;
  rawSize: number;
  readable: boolean;
  writable: boolean;
  executable: boolean;
  entropy: number;
};

export type ImportItem = {
  module: string;
  name: string;
  address: number;
  ordinal?: number | null;
};

export type ExportItem = {
  name: string;
  address: number;
  ordinal: number;
  forward?: string | null;
};

export type SymbolItem = {
  name: string;
  address: number;
  size: number;
  kind: string;
  source: string;
  isEntry: boolean;
};

export type StringItem = {
  address: number;
  offset: number;
  value: string;
  encoding: string;
  section: string;
  length: number;
};

export type BinaryView = {
  name: string;
  path: string;
  size: number;
  format: string;
  arch: string;
  bits: number;
  endian: string;
  subsystem: string;
  compiler: string;
  debugInfo: string;
  hash: string;
  protections: string[];
  libraries: string[];
  entry: number;
  imageBase: number;
  rangeStart: number;
  rangeEnd: number;
  sections: Section[];
  imports: ImportItem[];
  exports: ExportItem[];
  symbols: SymbolItem[];
  strings: StringItem[];
};

export type Tab = {
  id: string;
  kind: TabKind;
  pinned?: boolean;
  address?: number;
  title?: string;
};

export type FunctionItem = {
  address: number;
  end: number;
  name: string;
  demangled: string | null;
  signature: string;
  isEntry: boolean;
};

export type DisasmLine = {
  address: number;
  offset: number | null;
  bytes: string;
  size: number;
  mnemonic: string;
  operands: string;
  comment: string | null;
  target: number | null;
  symbol: string | null;
  kind: string;
  flow: string;
};

export type DisasmPage = {
  start: number;
  next: number;
  items: DisasmLine[];
  done: boolean;
  section: string | null;
  function: string | null;
};

export type Xref = {
  from: number;
  to: number;
  kind: string;
  text: string;
  section: string;
  fromFunc: number;
  toFunc: number | null;
  toName: string | null;
};

export type XrefResult = {
  address: number;
  name: string | null;
  xrefsTo: Xref[];
  xrefsFrom: Xref[];
};

export type PseudoVar = {
  name: string;
  kind: string;
  typeName: string;
  stackOffset: number | null;
  register: string | null;
  size: number;
  references: number[];
};

export type PseudoGlobal = {
  name: string;
  address: number;
  typeName: string;
  size: number;
  isString: boolean;
  references: number[];
};

export type PseudoStruct = {
  name: string;
  size: number;
  fields: Array<{ offset: number; size: number; typeName: string }>;
};

export type PseudoUnsupported = {
  address: number;
  block: number | null;
  text: string;
  note: string;
};

export type PseudoResult = {
  address: number;
  name: string;
  code: string;
  lifted: number;
  total: number;
  note: string | null;
  signature: {
    name: string;
    returnType: string;
    callingConv: string;
    text: string;
    params: PseudoVar[];
  };
  params: PseudoVar[];
  locals: PseudoVar[];
  globals: PseudoGlobal[];
  structs: PseudoStruct[];
  unsupported: PseudoUnsupported[];
  warnings: string[];
};

export type LogEntry = {
  time: string;
  level: LogLevel;
  text: string;
};

export type Toast = {
  id: number;
  text: string;
  tone?: 'ok' | 'warn';
};

export type MenuItem = {
  label?: string;
  icon?: LucideIcon;
  shortcut?: string;
  action?: () => void;
  divider?: boolean;
  danger?: boolean;
  disabled?: boolean;
};
