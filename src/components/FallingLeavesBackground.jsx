import { useEffect, useState } from 'react';

const LEAVES = [
  {
    id: 'leaf-1',
    variant: 0,
    x: '6%',
    size: 24,
    opacity: 0.14,
    fallDuration: '23s',
    fallDelay: '-4s',
    fallDrift: '12vw',
    swayDuration: '6.2s',
    swayDelay: '-1.5s',
    rotStart: '-20deg',
    rotMid: '14deg',
    rotEnd: '38deg',
  },
  {
    id: 'leaf-2',
    variant: 1,
    x: '19%',
    size: 19,
    opacity: 0.12,
    fallDuration: '27s',
    fallDelay: '-14s',
    fallDrift: '16vw',
    swayDuration: '7.1s',
    swayDelay: '-3.2s',
    rotStart: '12deg',
    rotMid: '-16deg',
    rotEnd: '-36deg',
  },
  {
    id: 'leaf-3',
    variant: 2,
    x: '33%',
    size: 28,
    opacity: 0.16,
    fallDuration: '21s',
    fallDelay: '-9s',
    fallDrift: '10vw',
    swayDuration: '5.8s',
    swayDelay: '-0.8s',
    rotStart: '-14deg',
    rotMid: '18deg',
    rotEnd: '42deg',
  },
  {
    id: 'leaf-4',
    variant: 0,
    x: '49%',
    size: 21,
    opacity: 0.13,
    fallDuration: '26s',
    fallDelay: '-18s',
    fallDrift: '15vw',
    swayDuration: '6.8s',
    swayDelay: '-2.6s',
    rotStart: '8deg',
    rotMid: '-22deg',
    rotEnd: '-44deg',
  },
  {
    id: 'leaf-5',
    variant: 1,
    x: '64%',
    size: 30,
    opacity: 0.17,
    fallDuration: '24s',
    fallDelay: '-6s',
    fallDrift: '11vw',
    swayDuration: '6.4s',
    swayDelay: '-4.1s',
    rotStart: '-24deg',
    rotMid: '12deg',
    rotEnd: '32deg',
  },
  {
    id: 'leaf-6',
    variant: 2,
    x: '79%',
    size: 20,
    opacity: 0.12,
    fallDuration: '28s',
    fallDelay: '-20s',
    fallDrift: '13vw',
    swayDuration: '7.4s',
    swayDelay: '-1.9s',
    rotStart: '16deg',
    rotMid: '-14deg',
    rotEnd: '-38deg',
  },
  {
    id: 'leaf-7',
    variant: 0,
    x: '90%',
    size: 25,
    opacity: 0.15,
    fallDuration: '22s',
    fallDelay: '-11s',
    fallDrift: '9vw',
    swayDuration: '5.9s',
    swayDelay: '-2.9s',
    rotStart: '-16deg',
    rotMid: '20deg',
    rotEnd: '40deg',
  },
  {
    id: 'leaf-8',
    variant: 1,
    x: '41%',
    size: 18,
    opacity: 0.11,
    fallDuration: '29s',
    fallDelay: '-23s',
    fallDrift: '14vw',
    swayDuration: '7.6s',
    swayDelay: '-0.4s',
    rotStart: '10deg',
    rotMid: '-18deg',
    rotEnd: '-32deg',
  },
];

function LeafShape({ variant }) {
  if (variant === 0) {
    return (
      <svg viewBox="0 0 32 32" fill="none" aria-hidden="true">
        <path
          d="M27 5C16.5 5.4 9.5 11.4 6.5 22.8C6 24.7 5.2 26.3 4 27.6C5.6 26.5 7.4 25.8 9.4 25.4C20.2 23.1 26.4 16.1 27 5Z"
          fill="currentColor"
        />
        <path
          d="M6.5 25.5C12.2 19.8 18.4 13.7 25.5 7"
          stroke="#211D29"
          strokeOpacity="0.45"
          strokeWidth="1.2"
          strokeLinecap="round"
        />
      </svg>
    );
  }
  if (variant === 1) {
    return (
      <svg viewBox="0 0 32 32" fill="none" aria-hidden="true">
        <path
          d="M25.5 4.5C15.5 6.8 9.2 13.6 8.2 24.4L5 27.8L6.2 29L9.4 25.6C19.4 24.2 25.1 17 25.5 4.5Z"
          fill="currentColor"
        />
        <path
          d="M9.6 24.2C14.5 19.2 19.6 13.8 24 7.4"
          stroke="#211D29"
          strokeOpacity="0.4"
          strokeWidth="1.15"
          strokeLinecap="round"
        />
      </svg>
    );
  }
  return (
    <svg viewBox="0 0 32 32" fill="none" aria-hidden="true">
      <path
        d="M28 6.5C19.8 4.4 11.7 8.4 7.6 17.5C6.4 20.3 5.7 23.2 5.4 26.4C8.4 25.9 11.3 25.1 14 23.8C22.4 19.7 26.9 13.9 28 6.5Z"
        fill="currentColor"
      />
      <path
        d="M7.2 24.8C13.6 19.8 19.8 14.3 25.8 8.3"
        stroke="#211D29"
        strokeOpacity="0.42"
        strokeWidth="1.15"
        strokeLinecap="round"
      />
    </svg>
  );
}

/**
 * Determine whether decorative falling leaves should run based on user
 * reduced-motion preference and device performance / data-saver hints.
 */
export function isLeafAnimationAllowed() {
  if (typeof window === 'undefined') return false;

  if (
    typeof window.matchMedia === 'function' &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches
  ) {
    return false;
  }

  const nav = typeof navigator !== 'undefined' ? navigator : null;
  if (nav?.connection?.saveData) return false;
  if (typeof nav?.hardwareConcurrency === 'number' && nav.hardwareConcurrency <= 2) {
    return false;
  }
  if (typeof nav?.deviceMemory === 'number' && nav.deviceMemory <= 2) {
    return false;
  }

  return true;
}

export function FallingLeavesBackground() {
  const [enabled, setEnabled] = useState(() => isLeafAnimationAllowed());

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') {
      return undefined;
    }

    const mediaQuery = window.matchMedia('(prefers-reduced-motion: reduce)');
    const syncPreference = () => setEnabled(isLeafAnimationAllowed());
    syncPreference();

    if (typeof mediaQuery.addEventListener === 'function') {
      mediaQuery.addEventListener('change', syncPreference);
      return () => mediaQuery.removeEventListener('change', syncPreference);
    }
    mediaQuery.addListener(syncPreference);
    return () => mediaQuery.removeListener(syncPreference);
  }, []);

  if (!enabled) return null;

  return (
    <div className="falling-leaves-layer" aria-hidden="true">
      {LEAVES.map((leaf) => (
        <span
          key={leaf.id}
          className="leaf-track"
          style={{
            '--leaf-x': leaf.x,
            '--leaf-opacity': leaf.opacity,
            '--fall-duration': leaf.fallDuration,
            '--fall-delay': leaf.fallDelay,
            '--fall-drift': leaf.fallDrift,
          }}
        >
          <span
            className="leaf-sway"
            style={{
              '--leaf-size': `${leaf.size}px`,
              '--sway-duration': leaf.swayDuration,
              '--sway-delay': leaf.swayDelay,
              '--rot-start': leaf.rotStart,
              '--rot-mid': leaf.rotMid,
              '--rot-end': leaf.rotEnd,
            }}
          >
            <LeafShape variant={leaf.variant} />
          </span>
        </span>
      ))}
    </div>
  );
}
