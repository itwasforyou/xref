import { useEffect } from 'react';
import { AlertCircle, CheckCircle2 } from 'lucide-react';
import { useApp } from '../core/store';

export function Toasts() {
  const { state, dispatch } = useApp();

  return (
    <div className="toasts" aria-live="polite">
      {state.toasts.map(toast => (
        <ToastItem key={toast.id} id={toast.id} text={toast.text} tone={toast.tone} onDone={() => dispatch({ type: 'dismissToast', id: toast.id })} />
      ))}
    </div>
  );
}

function ToastItem({ id, text, tone, onDone }: { id: number; text: string; tone?: 'ok' | 'warn'; onDone: () => void }) {
  useEffect(() => {
    const timer = window.setTimeout(onDone, 3400);

    return () => window.clearTimeout(timer);
  }, [id]);

  const warn = tone === 'warn';

  return (
    <div className={warn ? 'toast warn' : 'toast'}>
      {warn ? <AlertCircle size={15} /> : <CheckCircle2 size={15} />}
      <span>{text}</span>
    </div>
  );
}
