import type { ReactNode } from 'react';

type Props = {
  title: string;
  count?: number | string;
  children?: ReactNode;
};

export function SideHeader({ title, count, children }: Props) {
  return (
    <div className="side-head">
      <span className="side-title">{title}</span>
      {count != null && <span className="side-count">{count}</span>}
      <div className="side-head-space" />
      {children}
    </div>
  );
}
