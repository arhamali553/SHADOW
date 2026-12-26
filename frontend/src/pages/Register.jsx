/**
 * Register page.
 * Integrates with POST /auth/register endpoint.
 * Form validation, loading states, and API error handling.
 */

import { useState } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { useAuthHook } from '../hooks/useAuth';
import {
  validateRegisterForm,
  validateEmail,
  validatePassword,
  validateUsername,
} from '../utils/validation';

export default function Register() {
  const navigate = useNavigate();
  const { register, loading, error, clearError } = useAuthHook();

  const [formData, setFormData] = useState({
    username: '',
    email: '',
    password: '',
  });
  const [formErrors, setFormErrors] = useState({});
  const [submitError, setSubmitError] = useState(null);

  const handleChange = (e) => {
    const { name, value } = e.target;
    setFormData((prev) => ({ ...prev, [name]: value }));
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
    const errors = validateRegisterForm(formData);
    setFormErrors(errors);

    if (Object.keys(errors).length > 0) {
      return;
    }

    register(formData).then((result) => {
      if (result.success) {
        navigate('/login', { replace: true });
      } else {
        setSubmitError(result.error || 'Registration failed');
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
          <h1>Create Account</h1>
          <p>Join the SHADOW Security Assessment Platform</p>
        </div>

        {submitError && (
          <div className="error-message">{submitError}</div>
        )}

        <form onSubmit={handleSubmit} className="auth-form">
          <div className="form-group">
            <label htmlFor="username">Username</label>
            <input
              type="text"
              id="username"
              name="username"
              value={formData.username}
              onChange={handleChange}
              placeholder="Choose a username"
              maxLength={50}
            />
            {formErrors.username && <span className="field-error">{formErrors.username}</span>}
          </div>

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
              maxLength={128}
            />
            {formErrors.password && <span className="field-error">{formErrors.password}</span>}
            <span className="password-hint">At least 8 characters</span>
          </div>

          <button type="submit" className="btn btn-primary" disabled={loading}>
            {loading ? 'Creating account...' : 'Create Account'}
          </button>
        </form>

        <div className="auth-footer">
          <p>Already have an account?</p>
          <Link to="/login" className="auth-link">Sign in</Link>
        </div>
      </div>
    </div>
  );
}
