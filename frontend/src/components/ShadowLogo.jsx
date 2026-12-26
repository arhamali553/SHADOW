/**
 * Minimalist SHADOW SVG brand mark.
 */

export function ShadowLogo({ size = 24, showText = true }) {
  return (
    <span className="brand" style={{ display: 'inline-flex', alignItems: 'center', gap: '10px' }}>
      <svg width={size} height={size} viewBox="0 0 32 32" fill="none" aria-hidden="true">
        <rect width="32" height="32" rx="8" fill="#11161D" stroke="#252D38" />
        <path d="M16 6L25 23H7L16 6Z" fill="#00D98B" />
        <path d="M16 12.5L20.5 21H11.5L16 12.5Z" fill="#090C10" />
      </svg>
      {showText && <span className="brand-text" style={{ fontWeight: 700, letterSpacing: '-0.02em' }}>SHADOW</span>}
    </span>
  );
}
