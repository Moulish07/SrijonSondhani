import { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { portalService } from '../services/portalService.js';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [session, setSession] = useState({
    user: null,
    hasRegisteredProfile: false,
    memberId: null,
  });
  const [passwordRecoveryPending, setPasswordRecoveryPending] = useState(false);
  const [authCallbackError, setAuthCallbackError] = useState('');
  const [loading, setLoading] = useState(true);

  const refreshSession = useCallback(async () => {
    try {
      const data = await portalService.getSession();
      if (data?.passwordRecovery) {
        setPasswordRecoveryPending(true);
      }
      if (data?.authUrlError) {
        setAuthCallbackError(data.authUrlError);
      }
      setSession({
        user: data.user ?? null,
        hasRegisteredProfile: Boolean(data.hasRegisteredProfile),
        memberId: data.memberId ?? null,
      });
      return data;
    } catch {
      setSession({ user: null, hasRegisteredProfile: false, memberId: null });
      return null;
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshSession();

    if (typeof portalService.subscribeAuthChanges === 'function') {
      return portalService.subscribeAuthChanges((nextSession, event) => {
        if (event === 'PASSWORD_RECOVERY' || nextSession?.passwordRecovery) {
          setPasswordRecoveryPending(true);
        }
        if (nextSession?.authUrlError) {
          setAuthCallbackError(nextSession.authUrlError);
        }
        setSession({
          user: nextSession?.user ?? null,
          hasRegisteredProfile: Boolean(nextSession?.hasRegisteredProfile),
          memberId: nextSession?.memberId ?? null,
        });
        setLoading(false);
      });
    }
    return undefined;
  }, [refreshSession]);

  const signIn = useCallback(async (email, password, captchaToken) => {
    const data = await portalService.signIn(email, password, captchaToken);
    setPasswordRecoveryPending(false);
    setAuthCallbackError('');
    setSession({
      user: data.user ?? null,
      hasRegisteredProfile: Boolean(data.hasRegisteredProfile),
      memberId: data.memberId ?? null,
    });
    return data;
  }, []);

  const signOut = useCallback(async () => {
    try {
      await portalService.signOut();
    } finally {
      setPasswordRecoveryPending(false);
      setAuthCallbackError('');
      setSession({ user: null, hasRegisteredProfile: false, memberId: null });
    }
  }, []);

  const clearPasswordRecovery = useCallback(() => {
    setPasswordRecoveryPending(false);
    setAuthCallbackError('');
  }, []);

  return (
    <AuthContext.Provider
      value={{
        user: session.user,
        hasRegisteredProfile: session.hasRegisteredProfile,
        memberId: session.memberId,
        isAdmin: session.user?.role === 'ADMIN',
        passwordRecoveryPending,
        authCallbackError,
        clearPasswordRecovery,
        loading,
        refreshSession,
        signIn,
        signOut,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside AuthProvider');
  }
  return ctx;
}
