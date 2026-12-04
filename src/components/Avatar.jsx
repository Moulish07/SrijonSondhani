import { useEffect, useState } from 'react';

function getInitials(name) {
  const parts = String(name || '')
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  if (parts.length === 0) return 'S';
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase();
}

export function Avatar({ src, name, size = 44 }) {
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    setFailed(false);
  }, [src]);

  const radius = size >= 64 ? 'var(--radius-photo)' : '12px';

  return (
    <div
      className="avatar"
      style={{
        width: `${size}px`,
        height: `${size}px`,
        borderRadius: radius,
        fontSize: `${Math.max(12, Math.round(size * 0.34))}px`,
      }}
    >
      {src && !failed ? (
        <img
          src={src}
          alt={name ? `${name} profile photograph` : 'Member profile photograph'}
          onError={() => setFailed(true)}
        />
      ) : (
        <span aria-hidden="true">{getInitials(name)}</span>
      )}
    </div>
  );
}
