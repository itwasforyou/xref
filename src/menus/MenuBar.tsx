import { useEffect, useRef, useState } from 'react';
import { useActions, useApp } from '../core/store';
import { buildMenus, type MenuDef } from './menuData';
import type { MenuItem } from '../core/types';
import { cx } from '../core/format';

export function MenuBar() {
  const { state } = useApp();
  const actions = useActions();
  const [open, setOpen] = useState<string | null>(null);
  const ref = useRef<HTMLDivElement>(null);
  const menus = buildMenus({ state, actions });

  useEffect(() => {
    if (state.paletteOpen || state.settingsOpen) setOpen(null);
  }, [state.paletteOpen, state.settingsOpen]);

  useEffect(() => {
    if (!open) return;

    const onDown = (event: PointerEvent) => {
      if (ref.current && !ref.current.contains(event.target as Node)) setOpen(null);
    };

    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setOpen(null);
    };

    window.addEventListener('pointerdown', onDown, true);
    window.addEventListener('keydown', onKey);

    return () => {
      window.removeEventListener('pointerdown', onDown, true);
      window.removeEventListener('keydown', onKey);
    };
  }, [open]);

  const run = (item: MenuItem) => {
    if (item.disabled || !item.action) return;
    setOpen(null);
    item.action();
  };

  return (
    <nav className="menubar" ref={ref} aria-label="Main menu">
      {menus.map((menu: MenuDef) => (
        <div key={menu.label} className="menu-root">
          <button
            type="button"
            className={cx('menu-trigger', open === menu.label && 'open')}
            onClick={() => setOpen(open === menu.label ? null : menu.label)}
            onMouseEnter={() => { if (open) setOpen(menu.label); }}
          >
            {menu.label}
          </button>
          {open === menu.label && (
            <div className="menu-pop" role="menu">
              {menu.items.map((item, index) => item.divider ? (
                <div key={index} className="menu-sep" />
              ) : (
                <button
                  key={index}
                  type="button"
                  role="menuitem"
                  className={cx('menu-item', item.danger && 'danger')}
                  disabled={item.disabled}
                  onClick={() => run(item)}
                >
                  {item.icon ? <item.icon size={14} strokeWidth={1.8} /> : <span className="menu-icon-space" />}
                  <span className="menu-label">{item.label}</span>
                  {item.shortcut && <span className="menu-key">{item.shortcut}</span>}
                </button>
              ))}
            </div>
          )}
        </div>
      ))}
    </nav>
  );
}
