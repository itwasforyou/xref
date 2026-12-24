import type { LucideIcon } from 'lucide-react';
import type { ReactNode } from 'react';
import { cx } from '../core/format';

type Props = {
  icon: LucideIcon;
  title: string;
  action?: ReactNode;
  compact?: boolean;
};

export function EmptyState({ icon: Icon, title, action, compact }: Props) {
  return (
    <div className={cx('empty', compact && 'compact')}>
      <span className="empty-icon"><Icon size={compact ? 18 : 22} strokeWidth={1.7} /></span>
      <div className="empty-title">{title}</div>
      {action && <div className="empty-action">{action}</div>}
    </div>
  );
}
