import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import { Binary, ChevronRight } from 'lucide-react';
import { useActions, useApp } from '../core/store';
import type { BinaryView } from '../core/types';
import { isMapped, rowEnd, rowStart, sectionAt } from '../core/binary';
import { readHex } from '../core/backend';
import { addr, cx, parseAddress } from '../core/format';

const rowHeight = 23;
const pageRows = 64;
const maxScrollHeight = 16_000_000;
const hexHeads = Array.from({ length: 16 }, (_, index) => index.toString(16).padStart(2, '0'));
const asciiOf = (byte: number) => (byte >= 0x20 && byte <= 0x7e ? String.fromCharCode(byte) : '.');
const byteHex = (byte: number) => byte.toString(16).padStart(2, '0');

export function HexView({ bin }: { bin: BinaryView }) {
  const { state } = useApp();
  const actions = useActions();
  const [goto, setGoto] = useState('');
  const [scrollTop, setScrollTop] = useState(0);
  const [height, setHeight] = useState(520);
  const [pages, setPages] = useState<Map<number, Uint8Array>>(() => new Map());
  const [failed, setFailed] = useState<Set<number>>(() => new Set());
  const scrollerRef = useRef<HTMLDivElement>(null);
  const pending = useRef(new Set<number>());
  const selected = state.hexAddr;
  const start = rowStart(bin);
  const end = rowEnd(bin);
  const totalRows = Math.max(0, Math.ceil((end - start) / 16));
  const section = sectionAt(bin, selected);
  const contentHeight = totalRows * rowHeight;
  const scaled = contentHeight > maxScrollHeight;
  const scrollHeight = scaled ? maxScrollHeight : contentHeight;
  const maxScrollTop = Math.max(1, scrollHeight - height);
  const maxRow = Math.max(1, totalRows - 1);
  const rowAtScroll = (top: number) => {
    if (!scaled) return top / rowHeight;
    const clamped = Math.min(Math.max(0, top), maxScrollTop);
    return (clamped / maxScrollTop) * maxRow;
  };
  const scrollForRow = (row: number) => {
    if (!scaled) return row * rowHeight;
    const ratio = Math.min(1, Math.max(0, row / maxRow));
    return ratio * maxScrollTop;
  };

  useEffect(() => {
    const el = scrollerRef.current;

    if (!el) return;

    const observer = new ResizeObserver(() => setHeight(el.clientHeight));

    observer.observe(el);
    setHeight(el.clientHeight);

    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    const row = Math.floor((state.hexAddr - start) / 16);

    if (row >= 0 && row < totalRows) scrollerRef.current?.scrollTo({ top: scrollForRow(row) });
  }, [state.hexSeq, start, totalRows, height]);

  const topRow = rowAtScroll(scrollTop);
  const first = Math.max(0, Math.floor(topRow) - 2);
  const last = Math.min(totalRows, Math.ceil(rowAtScroll(scrollTop + height)) + 2);
  const rows = useMemo(() => Array.from({ length: Math.max(0, last - first) }, (_, index) => first + index), [first, last]);
  const firstPage = Math.floor(first / pageRows);
  const lastPage = Math.floor(Math.max(first, last - 1) / pageRows);

  useEffect(() => {
    for (let page = firstPage; page <= lastPage; page++) {
      if (pages.has(page) || failed.has(page) || pending.current.has(page)) continue;

      pending.current.add(page);
      const address = start + page * pageRows * 16;
      const length = Math.min(pageRows * 16, end - address);

      readHex(address, length)
        .then(bytes => {
          setPages(prev => {
            const next = new Map(prev);

            next.set(page, bytes);
            return next;
          });
        })
        .catch((err: unknown) => {
          setFailed(prev => new Set(prev).add(page));
          actions.log(`hex read failed at ${addr(address)}: ${err instanceof Error ? err.message : String(err)}`, 'warn');
        })
        .finally(() => pending.current.delete(page));
    }
  }, [firstPage, lastPage, pages, failed, start, end, actions]);

  const retryFailed = () => {
    setPages(prev => {
      const next = new Map(prev);

      for (const page of failed) next.delete(page);
      return next;
    });
    setFailed(new Set());
  };

  const selRow = Math.floor((selected - start) / 16);
  const selPage = pages.get(Math.floor(selRow / pageRows));
  const selIndex = (selRow % pageRows) * 16 + ((selected - start) % 16);
  const selByte = selPage && selIndex >= 0 && selIndex < selPage.length ? selPage[selIndex] : null;
  const delta = section ? selected - section.address : 0;
  const fileOffset = section && delta >= 0 && delta < section.rawSize ? section.offset + delta : null;

  const jump = (raw: string) => {
    const value = parseAddress(raw);

    if (value == null) {
      actions.toast('Invalid address');
      return;
    }

    if (!isMapped(bin, value)) {
      actions.toast('Address is not mapped');
      return;
    }

    actions.hex(value);
    setGoto('');
  };

  const onGotoKey = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.key === 'Enter') jump(goto);
  };

  return (
    <div className="hex">
      <div className="view-bar">
        <div className="crumbs">
          <Binary size={13} />
          <span>{bin.name}</span>
          <ChevronRight size={12} />
          <span>memory</span>
          <ChevronRight size={12} />
          <span className="crumb-fn">{section?.name ?? 'unmapped'}</span>
        </div>
        <div className="bar-actions hex-tools">
          <div className="hex-goto">
            <input value={goto} onChange={event => setGoto(event.target.value)} onKeyDown={onGotoKey} placeholder="Go to address…" spellCheck={false} aria-label="Go to address" />
            <button type="button" className="bar-btn" onClick={() => jump(goto)}>Go</button>
          </div>
          {failed.size > 0 && <button type="button" className="bar-btn" onClick={retryFailed}>Retry bytes</button>}
          <div className="hex-chips">
            {bin.sections.map(sec => (
              <button key={`${sec.name}-${sec.address}`} type="button" className={cx('chip', section?.address === sec.address && 'active')} onClick={() => actions.hex(sec.address)}>{sec.name}</button>
            ))}
          </div>
        </div>
      </div>
      <div className="hex-cols">
        <span className="hex-addr-col">Address</span>
        <span className="hex-bytes-col">
          {hexHeads.map((digit, index) => <span key={digit} className={cx('hex-head', index === 8 && 'gap')}>{digit}</span>)}
        </span>
        <span className="hex-ascii-col">ASCII</span>
      </div>
      <div className="hex-scroll" ref={scrollerRef} onScroll={event => setScrollTop(event.currentTarget.scrollTop)}>
        <div className="hex-rows" style={{ height: scrollHeight }}>
          {rows.map(row => {
            const base = start + row * 16;
            const pageIndex = Math.floor(row / pageRows);
            const page = pages.get(pageIndex);
            const pageOffset = (row % pageRows) * 16;
            const top = scaled ? scrollTop + (row - topRow) * rowHeight : row * rowHeight;

            return (
              <div key={row} className={cx('hex-row', row === selRow && 'current')} style={{ top, height: rowHeight }}>
                <span className="hex-addr-col mono">{addr(base)}</span>
                <span className="hex-bytes-col">
                  {Array.from({ length: 16 }, (_, index) => {
                    const address = base + index;
                    const mapped = isMapped(bin, address);
                    const value = mapped && page && pageOffset + index < page.length ? page[pageOffset + index] : null;

                    return (
                      <span
                        key={index}
                        className={cx('hex-cell', index === 8 && 'gap', address === selected && 'sel', !mapped && 'unmapped', value === 0 && 'zero')}
                        onClick={() => { if (mapped) actions.hexSelect(address); }}
                      >
                        {value == null ? (mapped ? '' : '??') : byteHex(value)}
                      </span>
                    );
                  })}
                </span>
                <span className="hex-ascii-col">
                  {Array.from({ length: 16 }, (_, index) => {
                    const address = base + index;
                    const mapped = isMapped(bin, address);
                    const value = mapped && page && pageOffset + index < page.length ? page[pageOffset + index] : null;

                    return (
                      <span
                        key={index}
                        className={cx('hex-char', address === selected && 'sel', value == null ? 'dim' : value < 0x20 || value > 0x7e ? 'dim' : 'print')}
                        onClick={() => { if (mapped) actions.hexSelect(address); }}
                      >
                        {value == null ? (mapped ? '' : '?') : asciiOf(value)}
                      </span>
                    );
                  })}
                </span>
              </div>
            );
          })}
        </div>
      </div>
      <div className="hex-status">
        <span className="mono hex-active">{addr(selected)}</span>
        <span>rva <span className="mono">0x{(selected - bin.imageBase).toString(16)}</span></span>
        <span>byte <span className="mono">{isMapped(bin, selected) && selByte != null ? byteHex(selByte) : '-'}</span></span>
        <span>offset <span className="mono">{fileOffset != null ? `0x${fileOffset.toString(16)}` : '-'}</span></span>
        <span>{section?.name ?? 'unmapped'}</span>
      </div>
    </div>
  );
}
