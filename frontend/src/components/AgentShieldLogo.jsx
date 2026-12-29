const AgentShieldLogo = ({ size = 40, showText = true, subtitle = 'Secure. Monitor. Protect.', compact = false }) => {
  const gradId = `as-shield-grad-${size}`;
  const accentId = `as-accent-grad-${size}`;

  return (
    <div style={{ display: 'inline-flex', alignItems: 'center', gap: 11, minWidth: 0 }}>
      <svg
        width={size}
        height={size}
        viewBox="0 0 48 48"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        aria-label="AgentShield AI logo"
        style={{ flexShrink: 0, filter: 'drop-shadow(0 4px 10px rgba(65, 105, 225, 0.22))' }}
      >
        <defs>
          <linearGradient id={gradId} x1="6" y1="4" x2="42" y2="44" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#4169E1" />
            <stop offset="55%" stopColor="#6366F1" />
            <stop offset="100%" stopColor="#8B5CF6" />
          </linearGradient>
          <linearGradient id={accentId} x1="14" y1="10" x2="34" y2="38" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#FFFFFF" />
            <stop offset="100%" stopColor="#DBEAFE" />
          </linearGradient>
        </defs>
        {/* Outer modern rounded shield */}
        <path
          d="M24 3L6 10.2V22.8C6 33.9 13.7 42.1 24 45C34.3 42.1 42 33.9 42 22.8V10.2L24 3Z"
          fill={`url(#${gradId})`}
        />
        {/* Subtle inner rim */}
        <path
          d="M24 6.4L9.4 12.2V22.7C9.4 31.8 15.6 38.7 24 41.4C32.4 38.7 38.6 31.8 38.6 22.7V12.2L24 6.4Z"
          stroke="rgba(255,255,255,0.28)"
          strokeWidth="1.2"
        />
        {/* Stylized letter A */}
        <path
          d="M24 12.5L14.5 34H18.9L20.9 29.1H27.1L29.1 34H33.5L24 12.5ZM24 18.9L25.9 25.1H22.1L24 18.9Z"
          fill={`url(#${accentId})`}
        />
        {/* Teal security node dot at apex */}
        <circle cx="24" cy="34" r="2.2" fill="#38BDF8" />
      </svg>

      {showText && !compact && (
        <div style={{ display: 'flex', flexDirection: 'column', minWidth: 0, lineHeight: 1.18 }}>
          <span style={{
            fontWeight: 800,
            fontSize: size >= 44 ? 20 : 15.5,
            letterSpacing: '-0.025em',
            color: '#172554',
            whiteSpace: 'nowrap',
          }}>
            AgentShield <span style={{
              background: 'linear-gradient(90deg, #4169E1, #8B5CF6)',
              WebkitBackgroundClip: 'text',
              WebkitTextFillColor: 'transparent',
            }}>AI</span>
          </span>
          <span style={{
            fontSize: 10.5,
            fontWeight: 600,
            color: '#64748B',
            letterSpacing: '0.02em',
            whiteSpace: 'nowrap',
          }}>
            {subtitle}
          </span>
        </div>
      )}
    </div>
  );
};

export default AgentShieldLogo;
