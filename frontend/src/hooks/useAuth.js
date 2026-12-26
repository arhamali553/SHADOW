/**
 * Convenience hook that wraps useAuth with additional helpers.
 */

import { useAuth } from '../context/AuthContext';

export function useAuthHook() {
  const { user, login, register, logout, loading, error, isAuthenticated, clearError } =
    useAuth();

  const hasRole = (role) => user && user.role === role;
  const hasAnyRole = (roles) => user && roles.includes(user.role);
  const isAdmin = hasRole('admin');
  const isAnalyst = hasRole('analyst');
  const isUser = hasRole('user');

  return {
    user,
    login,
    register,
    logout,
    loading,
    error,
    isAuthenticated,
    hasRole,
    hasAnyRole,
    isAdmin,
    isAnalyst,
    isUser,
    clearError,
  };
}

export default useAuthHook;
