import { createContext, useContext, useEffect, useState, useCallback } from 'react';
import { authApi } from '../services/api';

const AuthContext = createContext(null);

const getOrCreateDeviceId = () => {
  let id = localStorage.getItem('agentshield_device_id');
  if (!id) {
    id = (typeof crypto !== 'undefined' && crypto.randomUUID)
      ? crypto.randomUUID()
      : `dev-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
    localStorage.setItem('agentshield_device_id', id);
  }
  return id;
};

export const AuthProvider = ({ children }) => {
  const [user, setUser] = useState(() => {
    try {
      const saved = localStorage.getItem('agentshield_user');
      return saved ? JSON.parse(saved) : null;
    } catch {
      return null;
    }
  });
  const [token, setToken] = useState(() => localStorage.getItem('agentshield_token'));
  const [loading, setLoading] = useState(Boolean(localStorage.getItem('agentshield_token')));
  const [sessionMeta, setSessionMeta] = useState(null);
  const [stepUpPrompt, setStepUpPrompt] = useState(null); // { mode: 'STEP_UP_REQUIRED'|'FRESH_AUTH_REQUIRED', message, challengeId?, method? }

  const clearAuth = useCallback(() => {
    localStorage.removeItem('agentshield_token');
    localStorage.removeItem('agentshield_user');
    setToken(null);
    setUser(null);
    setSessionMeta(null);
    setStepUpPrompt(null);
  }, []);

  const logout = useCallback(async () => {
    try {
      if (localStorage.getItem('agentshield_token')) {
        await authApi.logout();
      }
    } catch {
      // Proceed with local sign-out even if token is already revoked/expired
    } finally {
      clearAuth();
    }
  }, [clearAuth]);

  const refreshProfile = useCallback(async () => {
    const res = await authApi.me();
    const data = res.data;
    setUser(data);
    localStorage.setItem('agentshield_user', JSON.stringify(data));
    setSessionMeta({
      sessionId: data.sessionId,
      sessionStatus: data.sessionStatus,
      riskScore: data.sessionRiskScore ?? 0,
      riskLevel: data.sessionRiskLevel || 'LOW',
      requiresStepUp: Boolean(data.requiresStepUp),
      mfaVerified: Boolean(data.mfaVerified),
      freshAuthActive: Boolean(data.freshAuthActive),
      legacyToken: Boolean(data.legacyToken),
    });
    return data;
  }, []);

  useEffect(() => {
    const onUnauthorized = () => clearAuth();
    const onStepUp = (e) => {
      setStepUpPrompt({
        mode: e.detail?.code || 'STEP_UP_REQUIRED',
        message: e.detail?.message || 'Additional verification is required for this operation.',
      });
    };
    window.addEventListener('agentshield:unauthorized', onUnauthorized);
    window.addEventListener('agentshield:step-up', onStepUp);
    return () => {
      window.removeEventListener('agentshield:unauthorized', onUnauthorized);
      window.removeEventListener('agentshield:step-up', onStepUp);
    };
  }, [clearAuth]);

  useEffect(() => {
    let active = true;
    if (!token) {
      setLoading(false);
      return;
    }
    refreshProfile()
      .catch(() => {
        if (!active) return;
        clearAuth();
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => { active = false; };
  }, [token, refreshProfile, clearAuth]);

  const login = async (credentials) => {
    const deviceId = getOrCreateDeviceId();
    const res = await authApi.login({ ...credentials, deviceId });
    const data = res.data;
    localStorage.setItem('agentshield_token', data.token);
    localStorage.setItem('agentshield_user', JSON.stringify(data.user));
    setToken(data.token);
    setUser(data.user);
    setSessionMeta({
      sessionId: data.sessionId,
      sessionStatus: data.sessionStatus,
      riskScore: data.riskScore ?? 0,
      riskLevel: data.riskLevel || 'LOW',
      requiresStepUp: Boolean(data.requiresStepUp),
      challengeId: data.challengeId || null,
      challengeMethod: data.challengeMethod || null,
    });
    if (data.requiresStepUp) {
      setStepUpPrompt({
        mode: 'STEP_UP_REQUIRED',
        message: `Unusual login detected (risk ${data.riskScore}/100 - ${data.riskLevel}). Verify your identity to unlock sensitive operations.`,
        challengeId: data.challengeId,
        method: data.challengeMethod,
      });
    }
    return data.user;
  };

  const register = async (payload) => {
    const deviceId = getOrCreateDeviceId();
    const res = await authApi.register({ ...payload, deviceId });
    const data = res.data;
    localStorage.setItem('agentshield_token', data.token);
    localStorage.setItem('agentshield_user', JSON.stringify(data.user));
    setToken(data.token);
    setUser(data.user);
    setSessionMeta({
      sessionId: data.sessionId,
      sessionStatus: data.sessionStatus || 'ACTIVE',
      riskScore: data.riskScore ?? 0,
      riskLevel: data.riskLevel || 'LOW',
      requiresStepUp: Boolean(data.requiresStepUp),
    });
    return data.user;
  };

  const updateUser = (updated) => {
    setUser(updated);
    localStorage.setItem('agentshield_user', JSON.stringify(updated));
  };

  return (
    <AuthContext.Provider value={{
      user,
      token,
      loading,
      sessionMeta,
      stepUpPrompt,
      setStepUpPrompt,
      refreshProfile,
      isAuthenticated: Boolean(user && token),
      isAdmin: user?.role === 'ADMIN',
      login,
      register,
      logout,
      updateUser,
    }}>
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = () => useContext(AuthContext);
