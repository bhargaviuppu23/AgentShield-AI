import { createContext, useContext, useEffect, useState, useCallback } from 'react';
import { authApi } from '../services/api';

const AuthContext = createContext(null);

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

  const logout = useCallback(() => {
    localStorage.removeItem('agentshield_token');
    localStorage.removeItem('agentshield_user');
    setToken(null);
    setUser(null);
  }, []);

  useEffect(() => {
    const onUnauthorized = () => logout();
    window.addEventListener('agentshield:unauthorized', onUnauthorized);
    return () => window.removeEventListener('agentshield:unauthorized', onUnauthorized);
  }, [logout]);

  useEffect(() => {
    let active = true;
    if (!token) {
      setLoading(false);
      return;
    }
    authApi
      .me()
      .then((res) => {
        if (!active) return;
        setUser(res.data);
        localStorage.setItem('agentshield_user', JSON.stringify(res.data));
      })
      .catch(() => {
        if (!active) return;
        logout();
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => { active = false; };
  }, [token, logout]);

  const login = async (credentials) => {
    const res = await authApi.login(credentials);
    localStorage.setItem('agentshield_token', res.data.token);
    localStorage.setItem('agentshield_user', JSON.stringify(res.data.user));
    setToken(res.data.token);
    setUser(res.data.user);
    return res.data.user;
  };

  const register = async (payload) => {
    const res = await authApi.register(payload);
    localStorage.setItem('agentshield_token', res.data.token);
    localStorage.setItem('agentshield_user', JSON.stringify(res.data.user));
    setToken(res.data.token);
    setUser(res.data.user);
    return res.data.user;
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
