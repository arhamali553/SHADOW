/**
 * ProtectedRoute component.
 * Fixed React Rules-of-Hooks bug and supports optional role checks.
 */

import { Navigate, useLocation } from 'react-router-dom';
import { sanitizeRedirectPath, useAuth } from '../context/AuthContext';

export function ProtectedRoute({ children, allowedRoles }) {
  const { user, isAuthenticated, loading } = useAuth();
  const location = useLocation();

  if (loading) {
    return (
      <div className="page-container">
        <div className="card">Checking session...</div>
      </div>
    );
  }

  if (!isAuthenticated || !user) {
    return <Navigate to="/login" state={{ from: sanitizeRedirectPath(location.pathname) }} replace />;
  }

  if (Array.isArray(allowedRoles) && !allowedRoles.includes(user.role)) {
    return <Navigate to="/dashboard" replace />;
  }

  return children;
}
