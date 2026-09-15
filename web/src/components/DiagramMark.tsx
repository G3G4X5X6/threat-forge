export default function DiagramMark() {
  return (
    <svg className="diagram" viewBox="0 0 420 220" role="img" aria-label="Trust boundary crossing from an internet user into an API and data store">
      <rect x="24" y="28" width="372" height="168" fill="none" stroke="#1d585c" strokeDasharray="6 5" />
      <text x="36" y="48" fill="#7fb3b6" fontSize="13" fontFamily="Source Serif 4, Georgia, serif">
        production
      </text>
      <rect x="48" y="88" width="92" height="48" fill="none" stroke="#c5ced9" strokeDasharray="4 3" />
      <text x="62" y="116" fill="#c5ced9" fontSize="12" fontFamily="Archivo, sans-serif">Internet</text>
      <rect x="188" y="88" width="92" height="48" fill="#141c2b" stroke="#eef1f4" />
      <text x="214" y="116" fill="#eef1f4" fontSize="12" fontFamily="Archivo, sans-serif">API</text>
      <rect x="308" y="88" width="64" height="48" fill="none" stroke="#eef1f4" strokeWidth="2" />
      <text x="318" y="116" fill="#eef1f4" fontSize="11" fontFamily="Archivo, sans-serif">Store</text>
      <line x1="140" y1="112" x2="188" y2="112" stroke="#6f2a1f" markerEnd="url(#arrow)" />
      <line x1="280" y1="112" x2="308" y2="112" stroke="#c5ced9" />
      <defs>
        <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 0 L 10 5 L 0 10 z" fill="#6f2a1f" />
        </marker>
      </defs>
    </svg>
  );
}
