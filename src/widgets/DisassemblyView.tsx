import { useEffect, useMemo, useState } from 'react';
import { Binary, ChevronRight, Cpu, FileCode, RefreshCw, TriangleAlert } from 'lucide-react';
import { useActions, useApp } from '../core/store';
import type { BinaryView, DisasmLine, FunctionItem, Xref } from '../core/types';
import { readDisasm, readXrefs } from '../core/backend';
import { functionAt, sectionAt } from '../core/binary';
import { addr, cx } from '../core/format';

const errorText = (err: unknown) => (err instanceof Error ? err.message : String(err));

function nameOf(fn: FunctionItem) {
  return fn.demangled || fn.name;
}

export function DisassemblyView({ bin, address }: { bin: BinaryView; address: number }) {
  const { state } = useApp();
  const actions = useActions();
  const fn = useMemo(() => functionAt(state.functions, address), [state.functions, address]);
  const [lines, setLines] = useState<DisasmLine[]>([]);
  const [pageFunction, setPageFunction] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [reload, setReload] = useState(0);
  const [selected, setSelected] = useState<number | null>(null);
  const [refs, setRefs] = useState<{ address: number; name: string | null; xrefsTo: Xref[]; xrefsFrom: Xref[] } | null>(null);
  const [refsLoading, setRefsLoading] = useState(false);
  const [refsError, setRefsError] = useState<string | null>(null);
  const name = fn ? nameOf(fn) : pageFunction || `sub_${address.toString(16)}`;

  useEffect(() => {
    if (state.functionsLoaded || state.functionsLoading || state.functionsError) return;

    actions.functions(bin.path, bin.hash);
  }, [state.functionsLoaded, state.functionsLoading, state.functionsError, bin.path, bin.hash, actions]);

  useEffect(() => {
    let alive = true;

    setLines([]);
    setPageFunction(null);
    setLoading(true);
    setError(null);
    setSelected(null);
    setRefs(null);
    setRefsError(null);

    readDisasm(bin.path, bin.hash, address, 0)
      .then(page => {
        if (!alive) return;

        setLines(page.items);
        setPageFunction(page.function);
        setLoading(false);
      })
      .catch(err => {
        if (!alive) return;

        setLines([]);
        setError(errorText(err));
        setLoading(false);
      });

    return () => { alive = false; };
  }, [bin.path, bin.hash, address, reload]);

  useEffect(() => {
    if (selected == null) {
      setRefs(null);
      setRefsError(null);
      setRefsLoading(false);
      return;
    }

    let alive = true;

    setRefs(null);
    setRefsError(null);
    setRefsLoading(true);

    readXrefs(bin.path, bin.hash, selected)
      .then(result => {
        if (!alive) return;

        setRefs(result);
        setRefsLoading(false);
      })
      .catch(err => {
        if (!alive) return;

        setRefsError(errorText(err));
        setRefsLoading(false);
      });

    return () => { alive = false; };
  }, [selected, bin.path, bin.hash]);

  const selectedLine = useMemo(() => lines.find(line => line.address === selected) ?? null, [lines, selected]);

  const openTarget = (target: number, inFunction: boolean) => {
    if (inFunction) actions.disasm(target);
    else actions.hex(target);
  };

  const list = (title: string, items: Xref[], targetOf: (xref: Xref) => number, empty: string) => (
    <div className="dis-ref-group">
      <div className="dis-ref-group-title">{title}<span className="dis-ref-count">{items.length}</span></div>
      {items.length === 0 && <div className="dis-ref-empty">{empty}</div>}
      {items.slice(0, 60).map((item, index) => {
        const target = targetOf(item);
        const inFunction =
          title === 'References to' ||
          item.toFunc != null ||
          (fn != null && target >= fn.address && target < fn.end) ||
          functionAt(state.functions, target) != null;

        return (
          <button key={`${item.from}-${item.to}-${item.kind}-${index}`} type="button" className="dis-ref-row" onClick={() => openTarget(target, inFunction)} title={`${addr(item.from)} -> ${addr(item.to)} ${item.kind}${item.toName ? ` ${item.toName}` : ''}`}>
            <span className="dis-ref-row-top">
              <span className="dis-ref-kind">{item.kind}</span>
              <span className="dis-ref-addr">{addr(title === 'References to' ? item.from : item.to)}</span>
              <span className="dis-ref-name-inline">{title === 'References to' ? item.text : item.toName || item.section}</span>
            </span>
            <span className="dis-ref-sub">{title === 'References to' ? `from ${addr(item.fromFunc)}` : item.text || `${addr(item.from)} -> ${addr(item.to)}`}</span>
          </button>
        );
      })}
      {items.length > 60 && <div className="dis-ref-empty">{items.length - 60} more references not shown</div>}
    </div>
  );

  return (
    <div className="dis">
      <div className="view-bar">
        <div className="crumbs">
          <Cpu size={13} />
          <span>{bin.name}</span>
          <ChevronRight size={12} />
          <span>disassembly</span>
          <ChevronRight size={12} />
          <span className="crumb-fn">{name}</span>
        </div>
        <div className="bar-actions">
          {fn && <button type="button" className="bar-btn" onClick={() => actions.pseudo(fn.address)} title="Show pseudocode"><FileCode size={13} />Pseudocode</button>}
          <button type="button" className="bar-btn" onClick={() => actions.hex(selected ?? address)} title="Show bytes in hex view"><Binary size={13} />Hex</button>
          <button type="button" className="icon-btn" onClick={() => setReload(value => value + 1)} aria-label="Reload disassembly" title="Disassemble again"><RefreshCw size={13} /></button>
        </div>
      </div>
      {fn && (
        <div className="dis-summary">
          <span className="dis-sig mono" title={fn.signature}>{fn.signature || name}</span>
          <div className="pseudo-meta">
            <span className="badge badge-accent">{addr(fn.address)}</span>
            {fn.isEntry && <span className="badge">entry</span>}
            {!loading && <span className="badge">{lines.length} instructions</span>}
          </div>
        </div>
      )}
      <div className="dis-body">
        <div className="dis-main">
          {lines.length === 0 && loading && (
            <div className="view-empty">
              <div className="pseudo-wait">
                <Cpu size={28} strokeWidth={1.5} />
                <span>Disassembling instructions…</span>
              </div>
            </div>
          )}
          {lines.length === 0 && !loading && error && (
            <div className="view-empty">
              <div className="pseudo-wait">
                <TriangleAlert size={26} strokeWidth={1.6} />
                <span>Could not disassemble this address</span>
                <div className="pseudo-error">{error}</div>
                <button type="button" className="btn btn-sm" onClick={() => setReload(value => value + 1)}>Retry</button>
              </div>
            </div>
          )}
          {lines.length === 0 && !loading && !error && (
            <div className="view-empty">
              <div className="pseudo-wait">
                <Cpu size={28} strokeWidth={1.5} />
                <span>No instructions at {addr(address)}</span>
              </div>
            </div>
          )}
          {lines.length > 0 && (
            <>
              <div className="dis-cols">
                <span>Address</span>
                <span>Bytes</span>
                <span>Instruction</span>
                <span>Symbol / comment</span>
              </div>
              <div className="dis-scroll" tabIndex={0} aria-label="Disassembly">
                <div className="dis-rows">
                  {lines.map(line => (
                    <button
                      key={line.address}
                      type="button"
                      className={cx('dis-row', selected === line.address && 'selected')}
                      onClick={() => setSelected(line.address)}
                    >
                      <span className="dis-addr">{addr(line.address)}</span>
                      <span className="dis-bytes">{line.bytes}</span>
                      <span className="dis-insn">
                        <span className={cx('dis-mnem', `k-${line.kind}`)}>{line.mnemonic}</span>
                        {line.operands && <span className="dis-ops"> {line.operands}</span>}
                      </span>
                      <span className="dis-ann">
                        {line.symbol && <span className="dis-sym">{line.symbol}</span>}
                        {line.comment && line.comment !== 'import' && <span className="dis-comment">{line.comment}</span>}
                      </span>
                    </button>
                  ))}
                </div>
                <div className="dis-end">End of {fn ? 'function' : 'section'} ({lines.length} instructions)</div>
              </div>
            </>
          )}
        </div>
        <aside className="dis-refs" aria-label="Instruction details">
          {selectedLine == null ? (
            <div className="dis-refs-body">
              <div className="dis-ref-title">Function</div>
              {fn ? (
                <>
                  <div className="dis-ref-name mono">{fn.name}</div>
                  <div className="dis-ref-sig mono">{fn.signature}</div>
                  <dl className="dis-facts">
                    <div><dt>Address</dt><dd className="mono">{addr(fn.address)}</dd></div>
                    <div><dt>End</dt><dd className="mono">{addr(fn.end)}</dd></div>
                    <div><dt>Size</dt><dd className="mono">{fn.end - fn.address} bytes</dd></div>
                    <div><dt>Section</dt><dd className="mono">{sectionAt(bin, fn.address)?.name ?? '-'}</dd></div>
                  </dl>
                </>
              ) : (
                <>
                  <div className="dis-ref-name mono">{pageFunction || addr(address)}</div>
                  <dl className="dis-facts">
                    <div><dt>Address</dt><dd className="mono">{addr(address)}</dd></div>
                    <div><dt>Section</dt><dd className="mono">{sectionAt(bin, address)?.name ?? '-'}</dd></div>
                  </dl>
                </>
              )}
              <div className="dis-ref-hint">Select an instruction to see its references.</div>
            </div>
          ) : (
            <div className="dis-refs-body">
              <div className="dis-ref-title">Instruction</div>
              <div className="dis-ref-name mono">{addr(selectedLine.address)}</div>
              <div className="dis-ref-insn mono">
                <span className={cx('dis-mnem', `k-${selectedLine.kind}`)}>{selectedLine.mnemonic}</span>
                {selectedLine.operands && <span> {selectedLine.operands}</span>}
              </div>
              <div className="dis-ref-bytes mono">{selectedLine.bytes}</div>
              {selectedLine.symbol && <div className="dis-ref-sig mono">{selectedLine.symbol}</div>}
              {refsLoading && <div className="dis-ref-note">Loading references…</div>}
              {refsError && (
                <div className="dis-ref-error">
                  <TriangleAlert size={12} />
                  <span>{refsError}</span>
                </div>
              )}
              {refs && (
                <>
                  {list('References to', refs.xrefsTo, item => item.from, 'No references point here.')}
                  {list('References from', refs.xrefsFrom, item => item.to, 'No references from this instruction.')}
                  <div className="dis-ref-hint">Click a reference to open it.</div>
                </>
              )}
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}
