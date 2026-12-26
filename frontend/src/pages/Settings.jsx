/**
 * Simplified Settings Page.
 * Sections: My Profile, Password & Security, Appearance, Notifications, Privacy.
 */

import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { notificationApi } from '../api/apiService';

export default function Settings() {
  const { user, theme, toggleTheme, logout } = useAuth();
  const [notifEnabled, setNotifEnabled] = useState(true);
  const [savedNotice, setSavedNotice] = useState('');

  useEffect(() => {
    notificationApi
      .preferences()
      .then((prefs) => {
        if (prefs && typeof prefs.security_alerts === 'boolean') {
          setNotifEnabled(prefs.security_alerts);
        }
      })
      .catch(() => {});
  }, []);

  const handleNotifToggle = async (checked) => {
    setNotifEnabled(checked);
    try {
      await notificationApi.updatePreferences({
        security_alerts: checked,
        report_alerts: checked,
      });
      setSavedNotice('Notification preference saved.');
    } catch {
      setSavedNotice('Preference updated locally.');
    }
  };

  return (
    <div className="page">
      <div className="page-header">
        <h1>Settings</h1>
        <p className="muted">Manage your profile, appearance, and notification preferences.</p>
      </div>

      {savedNotice && <div className="alert alert-info">{savedNotice}</div>}

      <div className="grid-2">
        <div className="card">
          <h2>My Profile</h2>
          <p><strong>Username:</strong> {user?.username || '—'}</p>
          <p><strong>Email:</strong> {user?.email || '—'}</p>
          <p><strong>Account Type:</strong> {user?.role || 'user'}</p>
        </div>

        <div className="card">
          <h2>Password & Security</h2>
          <p className="muted">Keep your account secure with a strong password.</p>
          <div style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap' }}>
            <Link to="/forgot-password" className="btn-secondary">Reset Password</Link>
            <button type="button" className="btn-secondary" onClick={logout}>Sign Out</button>
          </div>
        </div>

        <div className="card">
          <h2>Appearance</h2>
          <p className="muted">Current theme: <strong>{theme === 'dark' ? 'Dark' : 'Light'}</strong></p>
          <button type="button" className="btn-secondary" onClick={toggleTheme}>
            Switch to {theme === 'dark' ? 'Light' : 'Dark'} Mode
          </button>
        </div>

        <div className="card">
          <h2>Notifications</h2>
          <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
            <input
              type="checkbox"
              checked={notifEnabled}
              onChange={(e) => handleNotifToggle(e.target.checked)}
            />
            Receive analysis and report notifications
          </label>
          <div style={{ marginTop: '0.75rem' }}>
            <Link to="/notifications" className="btn-secondary">Open Notifications</Link>
          </div>
        </div>

        <div className="card">
          <h2>Privacy</h2>
          <p className="muted">
            SHADOW automatically hides sensitive tokens, cookies, and personal values before displaying results. Your uploaded data stays private to your account.
          </p>
        </div>
      </div>
    </div>
  );
}
