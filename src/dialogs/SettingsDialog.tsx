import { Moon, Settings, Sun } from 'lucide-react';
import { useApp } from '../core/store';
import { Modal } from '../common/Modal';
import { cx } from '../core/format';

export function SettingsDialog() {
  const { state, dispatch } = useApp();
  const close = () => dispatch({ type: 'settings', open: false });

  return (
    <Modal
      open={state.settingsOpen}
      onClose={close}
      title="Settings"
      icon={Settings}
      width={420}
      footer={<button type="button" className="btn btn-primary" onClick={close}>Done</button>}
    >
      <div className="set-group">
        <div className="set-label">Appearance</div>
        <div className="set-row">
          <div className="set-name">Color theme</div>
          <div className="seg">
            <button type="button" className={cx('seg-btn', state.theme === 'dark' && 'active')} onClick={() => dispatch({ type: 'theme', theme: 'dark' })}><Moon size={13} />Dark</button>
            <button type="button" className={cx('seg-btn', state.theme === 'light' && 'active')} onClick={() => dispatch({ type: 'theme', theme: 'light' })}><Sun size={13} />Light</button>
          </div>
        </div>
      </div>
      <div className="set-group">
        <div className="set-label">Editor</div>
        <div className="set-row">
          <div className="set-name">Code font size</div>
          <div className="stepper">
            <button type="button" onClick={() => dispatch({ type: 'fontSize', size: state.fontSize - 0.5 })} aria-label="Decrease font size">−</button>
            <span className="mono">{state.fontSize.toFixed(1)} px</span>
            <button type="button" onClick={() => dispatch({ type: 'fontSize', size: state.fontSize + 0.5 })} aria-label="Increase font size">+</button>
          </div>
        </div>
      </div>
    </Modal>
  );
}
