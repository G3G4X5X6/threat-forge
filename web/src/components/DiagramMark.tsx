export default function DiagramMark() {
  return (
    <svg className="diagram" viewBox="0 0 420 220" role="img" aria-label="Trust boundary crossing from an internet user into an API and data store">
      <rect x="24" y="28" width="372" height="168" fill="none" stroke="#2e6a6f" strokeDasharray="6 5" />
      <text x="36" y="48" fill="#7fb3b6" fontSize="12" fontFamily="Source Serif 4, Georgia, serif">
        production
      </text>
      <rect x="48" y="88" width="92" height="48" fill="none" stroke="#d7dde8" strokeDasharray="4 3" />
      <text x="58" y="116" fill="#d7dde8" fontSize="12">Internet</text>
      <rect x="188" y="88" width="92" height="48" fill="#1a2740" stroke="#f7f8fb" />
      <text x="212" y="116" fill="#f7f8fb" fontSize="12">API</text>
      <rect x="308" y="88" width="64" height="48" fill="none" stroke="#f7f8fb" strokeWidth="2" />
      <text x="318" y="116" fill="#f7f8fb" fontSize="11">Store</text>
      <line x1="140" y1="112" x2="188" y2="112" stroke="#8c3a22" markerEnd="url(#arrow)" />
      <line x1="280" y1="112" x2="308" y2="112" stroke="#d7dde8" />
      <defs>
        <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 0 L 10 5 L 0 10 z" fill="#8c3a22" />
        </marker>
      </defs>
    </svg>
  );
}
