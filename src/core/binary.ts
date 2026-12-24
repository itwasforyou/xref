import type { BinaryView, FunctionItem, Section, Tab } from './types';

export const sectionAt = (bin: BinaryView, address: number): Section | undefined =>
  bin.sections.find(sec => address >= sec.address && address < sec.address + sec.size);

export const isMapped = (bin: BinaryView, address: number, length = 1) =>
  bin.sections.some(sec => address < sec.address + sec.size && address + length > sec.address);

export const importsOf = (bin: BinaryView, module: string) => bin.imports.filter(imp => imp.module === module);

export const totalMapped = (bin: BinaryView) => bin.sections.reduce((sum, sec) => sum + sec.size, 0);

export const rowStart = (bin: BinaryView) => Math.floor(bin.rangeStart / 16) * 16;

export const rowEnd = (bin: BinaryView) => Math.ceil(bin.rangeEnd / 16) * 16;

export const functionAt = (functions: FunctionItem[], address: number) =>
  functions.find(item => address >= item.address && address < item.end);

export const functionLabel = (functions: FunctionItem[], address: number, fallback?: string) => {
  const fn = functions.find(item => item.address === address);

  return fn?.demangled || fn?.name || fallback || `sub_${address.toString(16)}`;
};

export const pseudoTarget = (bin: BinaryView, functions: FunctionItem[], active?: Tab, hexAddr?: number): FunctionItem | undefined => {
  if (active?.kind === 'pseudo' && active.address != null) return functions.find(fn => fn.address === active.address);

  const near = hexAddr != null ? functions.find(fn => hexAddr >= fn.address && hexAddr < fn.end) : undefined;

  if (near) return near;
  return functions.find(fn => fn.address === bin.entry) ?? functions.find(fn => fn.isEntry) ?? functions[0];
};

export const pseudoAddress = (bin: BinaryView, functions: FunctionItem[], active?: Tab, hexAddr?: number): number | undefined =>
  pseudoTarget(bin, functions, active, hexAddr)?.address ?? (active?.kind === 'pseudo' ? active.address : undefined) ?? (bin.entry || undefined);
