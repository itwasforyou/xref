export const addr = (value: number) => `0x${value.toString(16).toUpperCase()}`;

export const cx = (...parts: Array<string | false | null | undefined>) => parts.filter(Boolean).join(' ');

export const formatSize = (bytes: number) => {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
};

export const displayString = (value: string) => value.replace(/\n/g, '\\n').replace(/\r/g, '\\r').replace(/\t/g, '\\t');

export const timeNow = () => new Date().toTimeString().slice(0, 8);

export const parseAddress = (text: string): number | null => {
  const value = text.trim().toLowerCase();

  if (!value) return null;
  if (/^0x[0-9a-f]+$/.test(value)) return parseInt(value.slice(2), 16);
  if (/^[0-9a-f]+$/.test(value)) return /[a-f]/.test(value) || value.length > 5 ? parseInt(value, 16) : parseInt(value, 10);

  return null;
};

export const kindLabel = (kind: string) => {
  switch (kind) {
    case 'code': return 'Code';
    case 'rodata': return 'Read-only data';
    case 'data': return 'Writable data';
    case 'bss': return 'Uninitialized data';
    case 'header': return 'Headers';
    default: return 'Other';
  }
};
