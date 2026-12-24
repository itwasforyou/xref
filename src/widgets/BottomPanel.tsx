import { useEffect, useRef } from 'react';
import { ChevronDown, Terminal, Trash2 } from 'lucide-react';
import { useApp } from '../core/store';
import type { LogEntry } from '../core/types';
import { cx } from '../core/format';
import { EmptyState } from '../common/EmptyState';

export function BottomPanel() {
  const { state, dispatch } = useApp();

  return (
    <section className="panel" style={{ height: state.panelHeight }} aria-label="Bottom panel">
      <div className="panel-head">
        <div className="panel-tabs">
          <button type="button" className="panel-tab active">
            Console<span className="tab-count">{state.logs.length}</span>
          </button>
        </div>
        <div className="panel-head-right">
          {state.logs.length > 0 && (
            <button type="button" className="bar-btn" onClick={() => dispatch({ type: 'clearLogs' })}><Trash2 size={12} />Clear</button>
          )}
          <button type="button" className="icon-btn" title="Close panel (Ctrl+J)" aria-label="Close panel" onClick={() => dispatch({ type: 'togglePanel' })}>
            <ChevronDown size={15} />
          </button>
        </div>
      </div>
      <div className="panel-body">
        <ConsoleView logs={state.logs} />
      </div>
    </section>
  );
}

function ConsoleView({ logs }: { logs: LogEntry[] }) {
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const el = ref.current;

    if (el) el.scrollTop = el.scrollHeight;
  }, [logs.length]);

  if (!logs.length) return <EmptyState compact icon={Terminal} title="No output" />;

  return (
    <div className="console" ref={ref}>
      {logs.map((entry, index) => (
        <div key={index} className={cx('log-line', `log-${entry.level}`)}>
          <span className="log-time">{entry.time}</span>
          <span className="log-level">[{entry.level}]</span>
          <span className="log-text">{entry.text}</span>
        </div>
      ))}
    </div>
  );
}
