import { useActions, useApp } from '../core/store';
import type { BinaryView } from '../core/types';
import { sectionAt, totalMapped } from '../core/binary';
import { addr, cx, formatSize, kindLabel } from '../core/format';
import { SideHeader } from '../common/SideHeader';

export function SectionList({ bin }: { bin: BinaryView }) {
  const { state } = useApp();
  const actions = useActions();
  const activeTab = state.tabs.find(tab => tab.id === state.activeTab);
  const current = activeTab?.kind === 'hex' ? sectionAt(bin, state.hexAddr) : undefined;

  return (
    <div className="side-view">
      <SideHeader title="Sections" count={bin.sections.length} />
      <div className="mem-bar" aria-hidden="true">
        {bin.sections.map(sec => (
          <span key={`${sec.name}-${sec.address}`} className={`mem-seg k-${sec.kind}`} style={{ flexGrow: Math.max(sec.size, 64) }} title={`${sec.name}, ${formatSize(sec.size)}`} />
        ))}
      </div>
      <div className="mem-caption"><span className="mono">{addr(bin.rangeStart)}</span><span>{formatSize(totalMapped(bin))} mapped</span></div>
      <div className="side-list sec-list">
        {bin.sections.map(sec => (
          <button
            key={`${sec.name}-${sec.address}`}
            type="button"
            className={cx('sec-row', current?.address === sec.address && 'active')}
            onClick={() => actions.hex(sec.address)}
          >
            <div className="sec-top">
              <span className="sec-name">{sec.name}</span>
              <span className="sec-kind">{kindLabel(sec.kind)}</span>
              <span className="sec-perms">
                <span className={cx('perm', sec.readable && 'on r')}>r</span>
                <span className={cx('perm', sec.writable && 'on w')}>w</span>
                <span className={cx('perm', sec.executable && 'on x')}>x</span>
              </span>
            </div>
            <div className="sec-meta"><span className="mono">{addr(sec.address)}</span><span>{formatSize(sec.size)}</span></div>
            <div className="sec-entropy">
              <span className="entropy-label">entropy</span>
              <span className="entropy-track"><span className={`entropy-fill k-${sec.kind}`} style={{ width: `${Math.min(100, (sec.entropy / 8) * 100)}%` }} /></span>
              <span className="entropy-val">{sec.entropy.toFixed(2)}</span>
            </div>
          </button>
        ))}
      </div>
      <div className="side-foot"><span>{formatSize(totalMapped(bin))} mapped</span><span>base {addr(bin.imageBase)}</span></div>
    </div>
  );
}
