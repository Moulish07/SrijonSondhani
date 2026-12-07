import { useEffect, useRef } from 'react';
import { turnstileSiteKey } from '../lib/supabaseClient.js';

const TURNSTILE_SCRIPT_SRC =
  'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';

let scriptPromise = null;

function loadTurnstileScript() {
  if (typeof window === 'undefined') return Promise.reject(new Error('No window'));
  if (window.turnstile) return Promise.resolve(window.turnstile);
  if (scriptPromise) return scriptPromise;

  scriptPromise = new Promise((resolve, reject) => {
    const existing = document.querySelector(
      `script[src="${TURNSTILE_SCRIPT_SRC}"]`
    );
    if (existing) {
      existing.addEventListener('load', () => resolve(window.turnstile), {
        once: true,
      });
      existing.addEventListener('error', reject, { once: true });
      return;
    }

    const script = document.createElement('script');
    script.src = TURNSTILE_SCRIPT_SRC;
    script.async = true;
    script.defer = true;
    script.onload = () => resolve(window.turnstile);
    script.onerror = () => {
      scriptPromise = null;
      reject(new Error('Unable to load verification widget.'));
    };
    document.head.appendChild(script);
  });

  return scriptPromise;
}

function formatTurnstileError(code) {
  const str = String(code || '').trim();
  if (str.startsWith('1102')) {
    return `Verification widget error (${str}). Add this hostname to Cloudflare Turnstile.`;
  }
  if (str.startsWith('3000')) {
    return `Verification check interrupted (${str}). Disable ad-blockers/privacy shields for this site, check your device date/time, and reload.`;
  }
  return `Verification widget error${str ? ` (${str})` : ''}. Please refresh and try again.`;
}

/**
 * Lightweight Cloudflare Turnstile widget rendered only when
 * VITE_TURNSTILE_SITE_KEY is configured in the environment.
 */
export function TurnstileWidget({ onToken, onError, resetSignal = 0 }) {
  const containerRef = useRef(null);
  const widgetIdRef = useRef(null);
  const onTokenRef = useRef(onToken);
  const onErrorRef = useRef(onError);

  useEffect(() => {
    onTokenRef.current = onToken;
    onErrorRef.current = onError;
  }, [onToken, onError]);

  useEffect(() => {
    if (!turnstileSiteKey || !containerRef.current) return undefined;

    let cancelled = false;
    const container = containerRef.current;

    loadTurnstileScript()
      .then((turnstile) => {
        if (cancelled || !turnstile || !container) return;
        if (widgetIdRef.current !== null) return;
        container.replaceChildren();
        widgetIdRef.current = turnstile.render(container, {
          sitekey: turnstileSiteKey,
          theme: 'dark',
          callback: (token) => {
            onErrorRef.current?.('');
            onTokenRef.current?.(token);
          },
          'expired-callback': () => onTokenRef.current?.(''),
          'error-callback': (code) => {
            onTokenRef.current?.('');
            onErrorRef.current?.(formatTurnstileError(code));
          },
        });
      })
      .catch(() => {
        onTokenRef.current?.('');
        onErrorRef.current?.(
          'Unable to load verification widget. Check network or content security settings.'
        );
      });

    return () => {
      cancelled = true;
      if (widgetIdRef.current !== null && window.turnstile) {
        try {
          window.turnstile.remove(widgetIdRef.current);
        } catch {
          // Ignore cleanup errors on unmount
        }
        widgetIdRef.current = null;
      }
      container.replaceChildren();
    };
  }, []);

  useEffect(() => {
    if (resetSignal > 0 && widgetIdRef.current !== null && window.turnstile) {
      try {
        window.turnstile.reset(widgetIdRef.current);
      } catch {
        // Ignore reset error
      }
      onTokenRef.current?.('');
    }
  }, [resetSignal]);

  if (!turnstileSiteKey) return null;

  return <div ref={containerRef} style={{ minHeight: 65 }} />;
}
