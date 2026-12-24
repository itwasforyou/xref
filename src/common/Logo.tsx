export function Logo({ size = 22 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 120 120" fill="none" aria-hidden="true">
      <rect width="120" height="120" rx="26" fill="#1b1d20" />
      <path d="M46 86H36Q26 86 26 76V44Q26 34 36 34H44" stroke="#c8754c" strokeWidth="10" />
      <path d="M42 21L58 34L42 47Z" fill="#c8754c" stroke="#c8754c" strokeWidth="2" strokeLinejoin="round" />
      <rect x="64" y="29" width="34" height="10" rx="2" fill="#e6e1d8" />
      <rect x="44" y="55" width="40" height="10" rx="2" fill="#4a4d52" />
      <rect x="56" y="81" width="42" height="10" rx="2" fill="#e6e1d8" />
    </svg>
  );
}
