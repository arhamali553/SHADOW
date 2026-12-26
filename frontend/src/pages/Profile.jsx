/**
 * Profile page.
 * Displays and allows editing of the logged-in user's information.
 * Integrates with GET /auth/me endpoint.
 */

import { useState } from 'react';
import { useAuthHook } from '../hooks/useAuth';
import { validateEmail } from '../utils/validation';
import { authApi } from '../api/apiService';

export default function Profile() {
  const { user, logout } = useAuthHook();
  const [editing, setEditing] = useState(false);
  const [formData, setFormData] = useState({
    username: user?.username || '',
    email: user?.email || '',
  });
  const [formErrors, setFormErrors] = useState({});
  const [saveError, setSaveError] = useState(null);
  const [saving, setSaving] = useState(false);

  const handleChange = (e) => {
    const { name, value } = e.target;
    setFormData((prev) => ({ ...prev, [name]: value }));
    if (formErrors[name]) {
      setFormErrors((prev) => ({ ...prev, [name]: null }));
    }
  };

  const handleSave = async (e) => {
    e.preventDefault();
    const errors = {};
    const emailError = validateEmail(formData.email);
    if (emailError) errors.email = emailError;
    if (!formData.username) errors.username = 'Username is required';
    setFormErrors(errors);

    if (Object.keys(errors).length > 0) {
      return;
    }

    setSaving(true);
    setSaveError(null);
    try {
      // PUT /auth/me is not implemented in backend yet, but we handle the call
      // The endpoint may be added in a future phase
      const response = await authApi.put('/auth/me', formData);
      setEditing(false);
      // Refresh user data
      const profile = await authApi.me();
      window.__SHADOW_USER_ROLE__ = profile.role;
      window.location.reload();
    } catch (err) {
      setSaveError(
        err.body && err.body.detail ? err.body.detail : 'Failed to save profile'
      );
    } finally {
      setSaving(false);
    }
  };

  if (!user) {
    return null;
  }

  return (
    <div className="page">
      <div className="page-header">
        <h1>Profile</h1>
        <p>Manage your account information</p>
      </div>

      <div className="card profile-card">
        <div className="profile-header">
          <div className="user-avatar-large">{user.username.charAt(0).toUpperCase()}</div>
          <div className="user-identity">
            <h2>{user.username}</h2>
            <span className="user-email">{user.email}</span>
            <span className={`role-badge ${user.role === 'admin' ? 'admin' : user.role === 'analyst' ? 'analyst' : 'user'}`}>
              {user.role.charAt(0).toUpperCase() + user.role.slice(1)}
            </span>
          </div>
        </div>

        {editing ? (
          <form onSubmit={handleSave} className="edit-form">
            {saveError && <div className="error-message">{saveError}</div>}
            <div className="form-group">
              <label htmlFor="username">Username</label>
              <input
                type="text"
                id="username"
                name="username"
                value={formData.username}
                onChange={handleChange}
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
              />
              {formErrors.email && <span className="field-error">{formErrors.email}</span>}
            </div>
            <div className="form-actions">
              <button type="submit" className="btn btn-primary" disabled={saving}>
                {saving ? 'Saving...' : 'Save Changes'}
              </button>
              <button type="button" className="btn btn-secondary" onClick={() => setEditing(false)}>
                Cancel
              </button>
            </div>
          </form>
        ) : (
          <div className="profile-details">
            <div className="detail-row">
              <span className="detail-label">Username</span>
              <span className="detail-value">{user.username}</span>
            </div>
            <div className="detail-row">
              <span className="detail-label">Email</span>
              <span className="detail-value">{user.email}</span>
            </div>
            <div className="detail-row">
              <span className="detail-label">Role</span>
              <span className="detail-value">{user.role}</span>
            </div>
            <div className="detail-row">
              <span className="detail-label">Account Status</span>
              <span className="detail-value active">Active</span>
            </div>
            {user.created_at && (
              <div className="detail-row">
                <span className="detail-label">Member Since</span>
                <span className="detail-value">{new Date(user.created_at).toLocaleDateString()}</span>
              </div>
            )}
          </div>
        )}
        <div className="profile-actions">
          {editing ? null : (
            <button className="btn btn-secondary" onClick={() => setEditing(true)}>
              Edit Profile
            </button>
          )}
          <button className="btn btn-danger" onClick={logout}>
            Logout
          </button>
        </div>
      </div>
    </div>
  );
}
