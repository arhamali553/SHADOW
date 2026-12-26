/**
 * Authentication & Theme Context for SHADOW.
 * Supports Guest-First browsing, in-memory JWT storage, AuthModal triggers,
 * safe internal redirect allowlist, and dark/light theme preference.
 */

import {
  createContext,
  useContext,
  useState,
  useEffect,
  useCallback,
  useLayoutEffect,
  useRef,
} from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';
import {
  setAuthToken,
  clearAuthToken,
  refreshSession,
  authApi,
} from '../api/apiService';

const AuthContext = createContext(null);

const LOGIN_DESTINATIONS = [
  '/dashboard',
  '/analysis',
  '/project-review',
  '/getting-started',
  '/native',
  '/assessments',
  '/vulnerabilities',
  '/remediation',
  '/reconnaissance',
  '/assets',
  '/targets',
  '/ai',
  '/reports',
  '/analytics',
  '/profile',
  '/settings',
  '/admin',
  '/scan-history',
];

export function sanitizeRedirectPath(path) {
  if (typeof path !== 'string' || !path.startsWith('/') || path.startsWith('//')) {
    return null;
  }
  const clean = path.split('?')[0].split('#')[0];
  return LOGIN_DESTINATIONS.includes(clean) ? clean : '/dashboard';
}

// This random history marker is only for navigation. It carries no identity or credential.
function navigationMarker(reset = false) {
  try {
    const key = 'shadow_navigation';
    const marker = (!reset && sessionStorage.getItem(key)) || crypto.randomUUID();
    sessionStorage.setItem(key, marker);
    return marker;
  } catch {
    return null;
  }
}

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);
  const [restoring, setRestoring] = useState(true);
  const [error, setError] = useState(null);
  const navigate = useNavigate();
  const location = useLocation();
  const [signingOut, setSigningOut] = useState(false);
  const [logoutFailed, setLogoutFailed] = useState(false);
  const marker = useRef(null);
  const epoch = useRef(0);
  const staleEntry = user && marker.current && window.history.state?.shadowNavigation &&
    window.history.state.shadowNavigation !== marker.current;
  useLayoutEffect(() => {
    if (user && marker.current && !staleEntry) {
      window.history.replaceState({ ...window.history.state, shadowNavigation: marker.current }, '');
    }
  }, [user, location, staleEntry]);
  const [theme, setTheme] = useState(() => {
    try {
      return localStorage.getItem('shadow_theme') || 'dark';
    } catch {
      return 'dark';
    }
  });
  const [authModal, setAuthModal] = useState({
    open: false,
    mode: 'login',
    reason: '',
    redirectTo: null,
  });

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    try {
      localStorage.setItem('shadow_theme', theme);
    } catch {
      // ignore storage errors
    }
  }, [theme]);

  const toggleTheme = useCallback(() => {
    setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'));
  }, []);

  useEffect(() => {
    const signedOut = () => {
      epoch.current++;
      marker.current = navigationMarker(true);
      setUser(null);
      setLoading(false);
      setError(null);
      setAuthModal({ open: false, mode: 'login', reason: '', redirectTo: null });
      if (user) navigate('/dashboard', { replace: true, state: null });
    };
    window.addEventListener('shadow:signed-out', signedOut);
    return () => window.removeEventListener('shadow:signed-out', signedOut);
  }, [navigate, user]);

  useEffect(() => {
    let active = true;
    const start = epoch.current;
    refreshSession()
      .then((token) => token && active ? authApi.me() : null)
      .then((profile) => {
        if (active && start === epoch.current && profile) {
          marker.current = navigationMarker();
          setUser(profile);
        }
      })
      .catch(() => { if (active) clearAuthToken(); })
      .finally(() => {
        if (active) {
          setRestoring(false);
          setLoading(false);
        }
      });
    return () => {
      active = false;
    };
  }, []);

  const openAuthModal = useCallback(
    ({ mode = 'login', reason = '', redirectTo = null } = {}) => {
      setError(null);
      setAuthModal({
        open: true,
        mode,
        reason,
        redirectTo: redirectTo ? sanitizeRedirectPath(redirectTo) : null,
      });
    },
    []
  );

  const closeAuthModal = useCallback(() => {
    setError(null);
    setAuthModal((prev) => ({ ...prev, open: false, redirectTo: null }));
  }, []);

  const login = useCallback(async (credentials) => {
    setLoading(true);
    setError(null);
    try {
      const start = epoch.current;
      const data = await authApi.login(credentials);
      if (start !== epoch.current) return { success: false };
      setAuthToken(data.access_token);
      const profile = await authApi.me();
      if (start !== epoch.current) return { success: false };
      marker.current = navigationMarker(true);
      setUser(profile);
      return { success: true, user: profile };
    } catch (err) {
      clearAuthToken();
      setUser(null);
      const message = err?.message || 'Incorrect email or password.';
      setError(message);
      return { success: false, error: message };
    } finally {
      setLoading(false);
    }
  }, []);

  const register = useCallback(async (userData) => {
    setLoading(true);
    setError(null);
    try {
      const data = await authApi.register(userData);
      return { success: true, user: data };
    } catch (err) {
      const message = err?.message || 'Registration failed. Please try again.';
      setError(message);
      return { success: false, error: message };
    } finally {
      setLoading(false);
    }
  }, []);

  const logout = useCallback(async () => {
    setSigningOut(true);
    setLogoutFailed(false);
    try {
      await authApi.logout();
    } catch {
      setLogoutFailed(true);
    } finally {
      setSigningOut(false);
    }
  }, []);

  if (logoutFailed) return (
    <div role="alert">
      Server sign-out could not be confirmed. Retry before switching accounts.
      <button type="button" onClick={logout}>Retry sign out</button>
    </div>
  );
  if (signingOut) return <div role="status">Signing out...</div>;
  if (staleEntry) return <Navigate to="/dashboard" replace />;
  if (restoring) return <div role="status">Loading SHADOW...</div>;

  const value = {
    user,
    loading,
    error,
    login,
    register,
    logout,
    isAuthenticated: !!user,
    isGuest: !user,
    theme,
    toggleTheme,
    authModal,
    openAuthModal,
    closeAuthModal,
    clearError: () => setError(null),
  };

  return <AuthContext.Provider key={user?.id ?? user?.username ?? "guest"} value={value}>{children}</AuthContext.Provider>;
}

export const useAuth = () => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};
