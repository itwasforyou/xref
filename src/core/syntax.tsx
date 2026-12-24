import type { ReactNode } from 'react';

const keywords = new Set(['if', 'else', 'for', 'while', 'do', 'switch', 'case', 'default', 'break', 'continue', 'return', 'goto', 'sizeof', 'true', 'false', 'null', 'NULL']);
const types = new Set(['void', 'char', 'short', 'int', 'long', 'float', 'double', 'unsigned', 'signed', 'bool', 'struct', 'union', 'enum', 'class', 'const', 'static', 'extern', 'volatile', 'size_t', 'uint8_t', 'uint16_t', 'uint32_t', 'uint64_t', 'int8_t', 'int16_t', 'int32_t', 'int64_t']);
const tokenPattern = /(\/\*.*?\*\/|\/\/.*$|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\b[A-Za-z_][A-Za-z0-9_]*\b|\b0x[0-9a-fA-F]+\b|\b\d+\b)/g;

const tokenClass = (token: string) => {
  if (token.startsWith('//') || token.startsWith('/*')) return 'tok-comment';
  if (token.startsWith('"') || token.startsWith("'")) return 'tok-str';
  if (/^(0x[0-9a-fA-F]+|\d+)$/.test(token)) return 'tok-num';
  if (keywords.has(token)) return 'tok-kw';
  if (types.has(token) || /^undefined\d+$/.test(token)) return 'tok-type';
  return '';
};

export const highlightLine = (line: string): ReactNode[] => {
  const parts: ReactNode[] = [];
  let last = 0;
  let key = 0;

  tokenPattern.lastIndex = 0;

  let match = tokenPattern.exec(line);

  while (match) {
    if (match.index > last) parts.push(line.slice(last, match.index));

    const token = match[0];
    const cls = tokenClass(token);

    parts.push(cls ? <span key={key++} className={cls}>{token}</span> : token);
    last = match.index + token.length;
    match = tokenPattern.exec(line);
  }

  if (last < line.length) parts.push(line.slice(last));
  return parts.length > 0 ? parts : [' '];
};
