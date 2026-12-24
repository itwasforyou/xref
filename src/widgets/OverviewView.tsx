import { Binary, Boxes, Braces, Copy, FolderOpen, Layers, Package, Quote, ShieldCheck } from 'lucide-react';
import { useActions } from '../core/store';
import type { BinaryView } from '../core/types';
import { importsOf, totalMapped } from '../core/binary';
import { addr, cx, formatSize, kindLabel } from '../core/format';

export function OverviewView({ bin }: { bin: BinaryView }) {
  const actions = useActions();
  const total = totalMapped(bin);
  const stats = [
    { label: 'Sections', value: bin.sections.length, icon: Layers },
    { label: 'Imports', value: bin.imports.length, icon: Package },
    { label: 'Exports', value: bin.exports.length, icon: Boxes },
    { label: 'Symbols', value: bin.symbols.length, icon: Braces },
    { label: 'Strings', value: bin.strings.length, icon: Quote },
  ];

  return (
    <div className="ov">
      <section className="ov-hero">
        <div className="ov-hero-main">
          <div className="ov-file"><Binary size={26} strokeWidth={1.6} /></div>
          <div className="ov-hero-text">
            <div className="ov-title-row">
              <h1>{bin.name}</h1>
              <span className="badge badge-accent">{bin.format}</span>
              <span className="badge">{bin.arch}</span>
              <span className="badge">{bin.bits}-bit</span>
            </div>
            <div className="ov-path">
              <span className="mono">{bin.path}</span>
              <span>{formatSize(bin.size)}</span>
              <span>{bin.endian} endian</span>
            </div>
          </div>
        </div>
        <div className="ov-hero-actions">
          <button type="button" className="btn btn-primary" onClick={actions.openBinary}><FolderOpen size={14} />Open binary</button>
        </div>
      </section>

      <div className="ov-stats">
        {stats.map(item => (
          <div key={item.label} className="stat">
            <span className="stat-icon"><item.icon size={17} strokeWidth={1.8} /></span>
            <div>
              <div className="stat-val">{item.value}</div>
              <div className="stat-label">{item.label}</div>
            </div>
          </div>
        ))}
      </div>

      <div className="ov-grid">
        <div className="ov-col">
          <section className="card">
            <div className="card-head">
              <h3>Memory map</h3>
              <span className="card-meta">{bin.sections.length} sections, {formatSize(total)} mapped</span>
            </div>
            <div className="mem-bar big">
              {bin.sections.map(sec => (
                <span key={`${sec.name}-${sec.address}`} className={`mem-seg k-${sec.kind}`} style={{ flexGrow: Math.max(sec.size, 40) }} title={`${sec.name}, ${formatSize(sec.size)}`} />
              ))}
            </div>
            <div className="ov-legend">
              {bin.sections.map(sec => <span key={`${sec.name}-${sec.address}`}><i className={`lg-dot k-${sec.kind}`} />{sec.name}</span>)}
            </div>
            <table className="sec-table">
              <thead>
                <tr><th>Section</th><th>Address</th><th>Size</th><th>Perm</th><th>Entropy</th></tr>
              </thead>
              <tbody>
                {bin.sections.map(sec => (
                  <tr key={`${sec.name}-${sec.address}`} onClick={() => actions.hex(sec.address)}>
                    <td><span className="sec-table-name">{sec.name}</span><span className="sec-table-kind">{kindLabel(sec.kind)}</span></td>
                    <td className="mono">{addr(sec.address)}</td>
                    <td className="mono">{formatSize(sec.size)}</td>
                    <td>
                      <span className={cx('perm-chip', sec.readable && 'on r')}>r</span>
                      <span className={cx('perm-chip', sec.writable && 'on w')}>w</span>
                      <span className={cx('perm-chip', sec.executable && 'on x')}>x</span>
                    </td>
                    <td>
                      <span className="entropy-cell">
                        <span className="entropy-track"><span className={`entropy-fill k-${sec.kind}`} style={{ width: `${(sec.entropy / 8) * 100}%` }} /></span>
                        <span className="entropy-val">{sec.entropy.toFixed(2)}</span>
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        </div>

        <div className="ov-col">
          <section className="card">
            <div className="card-head">
              <h3>Details</h3>
            </div>
            <dl className="ov-details">
              <div>
                <dt>Entry point</dt>
                <dd>{bin.entry ? <button type="button" className="link mono" onClick={() => actions.hex(bin.entry)}>{addr(bin.entry)}</button> : '-'}</dd>
              </div>
              <div><dt>Image base</dt><dd className="mono">{addr(bin.imageBase)}</dd></div>
              <div><dt>Compiler</dt><dd>{bin.compiler}</dd></div>
              {bin.debugInfo && <div><dt>Debug info</dt><dd>{bin.debugInfo}</dd></div>}
              <div>
                <dt>SHA-256</dt>
                <dd>
                  <span className="hash-line">
                    <span className="mono hash-text" title={bin.hash}>{bin.hash.slice(0, 14)}…{bin.hash.slice(-8)}</span>
                    <button type="button" className="icon-btn tiny" aria-label="Copy SHA-256" title="Copy SHA-256" onClick={() => actions.copy(bin.hash, 'SHA-256')}><Copy size={12} /></button>
                  </span>
                </dd>
              </div>
            </dl>
            {bin.protections.length > 0 && (
              <div className="ov-block">
                <div className="ov-block-title"><ShieldCheck size={13} />Protections</div>
                <div className="chips">{bin.protections.map((item, index) => <span key={`${item}-${index}`} className="badge badge-soft">{item}</span>)}</div>
              </div>
            )}
            {bin.libraries.length > 0 && (
              <div className="ov-block">
                <div className="ov-block-title"><Package size={13} />Libraries</div>
                {bin.libraries.map((lib, index) => (
                  <button key={`${lib}-${index}`} type="button" className="lib-row" onClick={() => actions.activity('imports')}>
                    <span className="mono">{lib}</span>
                    <span className="lib-count">{importsOf(bin, lib).length} imports</span>
                  </button>
                ))}
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}
