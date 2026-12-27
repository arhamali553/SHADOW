/**
 * Login page.
 * Integrates with POST /auth/login endpoint.
 * Form validation, loading states, and API error handling.
 */

import { useState } from 'react';
import { useNavigate, useLocation, Link } from 'react-router-dom';
import { useAuthHook } from '../hooks/useAuth';
import { sanitizeRedirectPath } from '../context/AuthContext';
import {
  validateLoginForm,
  validateEmail,
  validatePassword,
} from '../utils/validation';

export default function Login() {
  const navigate = useNavigate();
  const location = useLocation();
  const { login, loading, error, clearError } = useAuthHook();

  const [formData, setFormData] = useState({
    email: '',
    password: '',
  });
  const [formErrors, setFormErrors] = useState({});
  const [submitError, setSubmitError] = useState(null);

  const handleChange = (e) => {
    const { name, value } = e.target;
    setFormData((prev) => ({ ...prev, [name]: value }));
    // Clear field error when user starts typing
    if (formErrors[name]) {
      setFormErrors((prev) => ({ ...prev, [name]: null }));
    }
    if (submitError) {
      clearError();
      setSubmitError(null);
    }
  };

  const handleSubmit = (e) => {
    e.preventDefault();
    const errors = validateLoginForm(formData);
    setFormErrors(errors);

    if (Object.keys(errors).length > 0) {
      return;
    }

    login(formData).then((result) => {
      if (result.success) {
        // Redirect to the user's own dashboard by default. Only honor a
        // saved "from" destination when it is a safe, non-resource-specific
        // path (e.g. /dashboard, /reports, /analysis). Never redirect to a
        // previous account's resource-specific URL such as /reports/:id.
        const from = location.state?.from;
        const safeFrom =
          from && typeof from === 'string' && from.startsWith('/') && !from.startsWith('//')
            ? from
            : null;
        const isResourceSpecific = /\/reports\/\d|\/vulnerabilities\/\d|\/assessments\/\d|\/recon\/\d|\/assets\/\d|\/targets\/\d/.test(safeFrom || '');
        const dest = !isResourceSpecific && sanitizeRedirectPath(safeFrom)
          ? sanitizeRedirectPath(safeFrom)
          : '/dashboard';
        navigate(dest, { replace: true });
      } else {
        setSubmitError(result.error || 'Login failed');
      }
    });
  };

  return (
    <div className="auth-page">
      <div className="auth-card">
        <div className="auth-header">
          <div className="brand">
            <span className="brand-icon">▲</span>
            <span className="brand-text">SHADOW</span>
          </div>
          <h1>Sign In</h1>
          <p>Enter your credentials to access the platform</p>
        </div>

        {submitError && (
          <div className="error-message">{submitError}</div>
        )}

        <form onSubmit={handleSubmit} className="auth-form">
          <div className="form-group">
            <label htmlFor="email">Email Address</label>
            <input
              type="email"
              id="email"
              name="email"
              value={formData.email}
              onChange={handleChange}
              placeholder="you@example.com"
            />
            {formErrors.email && <span className="field-error">{formErrors.email}</span>}
          </div>

          <div className="form-group">
            <label htmlFor="password">Password</label>
            <input
              type="password"
              id="password"
              name="password"
              value={formData.password}
              onChange={handleChange}
              placeholder="••••••••"
            />
            {formErrors.password && <span className="field-error">{formErrors.password}</span>}
          </div>

          <button type="submit" className="btn btn-primary" disabled={loading}>
            {loading ? 'Signing in...' : 'Sign In'}
          </button>
        </form>

        <div className="auth-footer">
          <p><Link to="/forgot-password" className="auth-link">Forgot password?</Link></p>
          <p>Don't have an account?</p>
          <Link to="/register" className="auth-link">Create an account</Link>
        </div>
      </div>
    </div>
  );
}
