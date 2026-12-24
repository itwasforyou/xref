import { useEffect, useMemo, useState } from 'react';
import { Binary, ChevronRight, Copy, Cpu, FileCode, RefreshCw, TriangleAlert } from 'lucide-react';
import { useActions, useApp } from '../core/store';
import type { BinaryView, PseudoResult } from '../core/types';
import { cachedPseudo, decompileFunction } from '../core/backend';
import { functionLabel } from '../core/binary';
import { addr } from '../core/format';
import { highlightLine } from '../core/syntax';

const errorText = (err: unknown) => (err instanceof Error ? err.message : String(err));

export function PseudocodeView({ bin, address }: { bin: BinaryView; address: number }) {
  const { state } = useApp();
  const actions = useActions();
  const cached = cachedPseudo(bin.path, bin.hash, address);
  const [result, setResult] = useState<PseudoResult | null>(() => cached);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(() => cached == null);
  const [reload, setReload] = useState(0);
  const name = result?.name || functionLabel(state.functions, address);

  useEffect(() => {
    let alive = true;

    if (reload === 0) {
      const hit = cachedPseudo(bin.path, bin.hash, address);

      if (hit) {
        setResult(hit);
        setError(null);
        setLoading(false);
        return () => { alive = false; };
      }
    }

    setLoading(true);
    setError(null);
    if (reload > 0) setResult(null);

    decompileFunction(bin.path, bin.hash, address, reload > 0)
      .then(value => {
        if (!alive) return;
        setResult(value);
        setLoading(false);
      })
      .catch(err => {
        if (!alive) return;
        setError(errorText(err));
        setLoading(false);
      });

    return () => { alive = false; };
  }, [address, bin.path, bin.hash, reload]);

  const lines = useMemo(() => (result?.code.replace(/\n$/, '') ?? '').split('\n'), [result?.code]);
  const notices: Array<{ text: string; mono?: boolean }> = [];

  if (result) {
    if (result.note) notices.push({ text: result.note });
    result.warnings.forEach(text => notices.push({ text }));
    result.unsupported.slice(0, 3).forEach(item => notices.push({ text: `${addr(item.address)}: ${item.note || item.text}`, mono: true }));
    if (result.unsupported.length > 3) notices.push({ text: `${result.unsupported.length - 3} more unsupported instructions` });
  }

  return (
    <div className="pseudo">
      <div className="view-bar">
        <div className="crumbs">
          <FileCode size={13} />
          <span>{bin.name}</span>
          <ChevronRight size={12} />
          <span>pseudocode</span>
          <ChevronRight size={12} />
          <span className="crumb-fn">{name}</span>
        </div>
        <div className="bar-actions">
          <button type="button" className="bar-btn" onClick={() => actions.disasm(address)} title="Show disassembly"><Cpu size={13} />Disasm</button>
          <button type="button" className="bar-btn" onClick={() => actions.hex(address)} title="Show function bytes"><Binary size={13} />Hex</button>
          <button type="button" className="icon-btn" onClick={() => setReload(value => value + 1)} aria-label="Refresh pseudocode" title="Decompile again"><RefreshCw size={13} /></button>
          <button type="button" className="bar-btn" disabled={!result} onClick={() => { if (result) void actions.copy(result.code, 'Pseudocode'); }} title="Copy pseudocode"><Copy size={13} />Copy</button>
        </div>
      </div>
      {loading && (
        <div className="view-empty">
          <div className="pseudo-wait">
            <FileCode size={28} strokeWidth={1.5} />
            <span>Decompiling function…</span>
          </div>
        </div>
      )}
      {!loading && error && (
        <div className="view-empty">
          <div className="pseudo-wait">
            <TriangleAlert size={26} strokeWidth={1.6} />
            <span>Could not decompile function</span>
            <div className="pseudo-error">{error}</div>
            <button type="button" className="btn btn-sm" onClick={() => setReload(value => value + 1)}>Retry</button>
          </div>
        </div>
      )}
      {!loading && result && (
        <>
          {notices.length > 0 && (
            <div className="pseudo-notices">
              {notices.map((item, index) => (
                <div key={index} className="pseudo-notice">
                  <TriangleAlert size={12} />
                  <span className={item.mono ? 'mono' : undefined}>{item.text}</span>
                </div>
              ))}
            </div>
          )}
          <div className="pseudo-scroll" tabIndex={0} aria-label="Decompiled pseudocode">
            <div className="pseudo-code">
              {lines.map((line, index) => (
                <div key={index} className="pseudo-line">
                  <span className="pseudo-line-no">{index + 1}</span>
                  <span className="pseudo-text">{highlightLine(line)}</span>
                </div>
              ))}
            </div>
          </div>
        </>
      )}
    </div>
  );
}
