/**
 * Decorative hero diagram for the auth screens. Colours are CSS custom
 * properties so the artwork always tracks the stylesheet tokens instead of
 * carrying a hand-copied palette.
 */
export default function DiagramMark() {
  return (
    <svg className="diagram" viewBox="0 0 420 220" role="img" aria-label="Trust boundary crossing from an internet user into an API and data store">
      <rect x="24" y="28" width="372" height="168" fill="none" stroke="var(--patina)" strokeDasharray="6 5" />
      <text x="36" y="48" fill="var(--diagram-label)" fontSize="13">
        production
      </text>
      <rect x="48" y="88" width="92" height="48" fill="none" stroke="var(--on-ink)" strokeDasharray="4 3" />
      <text x="62" y="116" fill="var(--on-ink)" fontSize="12">Internet</text>
      <rect x="188" y="88" width="92" height="48" fill="var(--ink)" stroke="var(--sheet)" />
      <text x="214" y="116" fill="var(--sheet)" fontSize="12">API</text>
      <rect x="308" y="88" width="64" height="48" fill="none" stroke="var(--sheet)" strokeWidth="2" />
      <text x="318" y="116" fill="var(--sheet)" fontSize="11">Store</text>
      <line x1="140" y1="112" x2="188" y2="112" stroke="var(--oxide)" markerEnd="url(#arrow)" />
      <line x1="280" y1="112" x2="308" y2="112" stroke="var(--on-ink)" />
      <defs>
        <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 0 L 10 5 L 0 10 z" fill="var(--oxide)" />
        </marker>
      </defs>
    </svg>
  );
}
