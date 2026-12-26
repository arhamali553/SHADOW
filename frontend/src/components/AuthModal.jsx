/**
 * Accessible Authentication Modal for Guest-First workflows.
 * Opens when a guest triggers a protected action, explaining why sign-in is required.
 */

import { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';

export function AuthModal() {
  const navigate = useNavigate();
  const { authModal, closeAuthModal, login, register, loading } = useAuth();
  const [tab, setTab] = useState('login');
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [localError, setLocalError] = useState('');
  const [notice, setNotice] = useState('');

  useEffect(() => {
    if (authModal.open) {
      setTab(authModal.mode === 'register' ? 'register' : 'login');
      setLocalError('');
      setNotice('');
    }
  }, [authModal.open, authModal.mode]);

  if (!authModal.open) return null;

  const handleSubmit = async (e) => {
    e.preventDefault();
    setLocalError('');
    setNotice('');

    if (!email.trim() || !email.includes('@')) {
      setLocalError('Please enter a valid email address.');
      return;
    }
    if (password.length < 8) {
      setLocalError('Password must be at least 8 characters.');
      return;
    }

    if (tab === 'login') {
      const res = await login({ email: email.trim(), password });
      if (res.success) {
        const dest = authModal.redirectTo;
        closeAuthModal();
        navigate(dest || '/dashboard', { replace: true });
      } else {
        setLocalError(res.error || 'Incorrect email or password.');
      }
      return;
    }

    if (!username.trim() || username.trim().length < 3) {
      setLocalError('Username must be at least 3 characters.');
      return;
    }
    if (password !== confirmPassword) {
      setLocalError('Passwords do not match.');
      return;
    }

    const regRes = await register({
      username: username.trim(),
      email: email.trim(),
      password,
    });
    if (regRes.success) {
      const loginRes = await login({ email: email.trim(), password });
      if (loginRes.success) {
        const dest = authModal.redirectTo;
        closeAuthModal();
        navigate(dest || '/dashboard', { replace: true });
      } else {
        setTab('login');
        setNotice('Account created. Please sign in.');
      }
    } else {
      setLocalError(regRes.error || 'Registration failed.');
    }
  };

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="auth-modal-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) closeAuthModal();
      }}
    >
      <div className="modal-card">
        <div className="modal-header">
          <div>
            <h2 id="auth-modal-title">
              {tab === 'login' ? 'Sign In to Continue' : 'Create Your Account'}
            </h2>
            {authModal.reason && (
              <p className="modal-subtitle">{authModal.reason}</p>
            )}
          </div>
          <button
            type="button"
            className="icon-btn"
            onClick={closeAuthModal}
            aria-label="Close modal"
          >
            ✕
          </button>
        </div>

        <div className="modal-tabs">
          <button
            type="button"
            className={`tab-btn ${tab === 'login' ? 'active' : ''}`}
            onClick={() => {
              setTab('login');
              setLocalError('');
            }}
          >
            Sign In
          </button>
          <button
            type="button"
            className={`tab-btn ${tab === 'register' ? 'active' : ''}`}
            onClick={() => {
              setTab('register');
              setLocalError('');
            }}
          >
            Create Account
          </button>
        </div>

        {localError && <div className="error-message">{localError}</div>}
        {notice && <div className="alert alert-info">{notice}</div>}

        <form onSubmit={handleSubmit} className="auth-form">
          {tab === 'register' && (
            <div className="form-group">
              <label htmlFor="modal-username">Username</label>
              <input
                id="modal-username"
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="Choose a username"
                maxLength={50}
              />
            </div>
          )}

          <div className="form-group">
            <label htmlFor="modal-email">Email Address</label>
            <input
              id="modal-email"
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="you@example.com"
            />
          </div>

          <div className="form-group">
            <label htmlFor="modal-password">Password</label>
            <div className="password-input-wrap">
              <input
                id="modal-password"
                type={showPassword ? 'text' : 'password'}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="At least 8 characters"
              />
              <button
                type="button"
                className="toggle-pw-btn"
                onClick={() => setShowPassword((p) => !p)}
              >
                {showPassword ? 'Hide' : 'Show'}
              </button>
            </div>
          </div>

          {tab === 'register' && (
            <div className="form-group">
              <label htmlFor="modal-confirm">Confirm Password</label>
              <input
                id="modal-confirm"
                type={showPassword ? 'text' : 'password'}
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="Repeat password"
              />
            </div>
          )}

          <button type="submit" className="btn-primary" disabled={loading}>
            {loading
              ? 'Please wait...'
              : tab === 'login'
              ? 'Sign In'
              : 'Create Account'}
          </button>
        </form>

        <div className="modal-footer" style={{ display: 'flex', flexDirection: 'column', gap: '0.4rem', alignItems: 'center' }}>
          {tab === 'login' && (
            <button
              type="button"
              className="btn-ghost"
              onClick={() => {
                closeAuthModal();
                navigate('/forgot-password');
              }}
            >
              Forgot Password?
            </button>
          )}
          <button
            type="button"
            className="btn-ghost"
            onClick={closeAuthModal}
          >
            Continue Exploring
          </button>
        </div>
      </div>
    </div>
  );
}
