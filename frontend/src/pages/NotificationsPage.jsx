/**
 * Notification Center page for authenticated users.
 */

import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { notificationApi } from '../api/apiService';

export default function NotificationsPage() {
  const [items, setItems] = useState([]);
  const [prefs, setPrefs] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const load = async () => {
    setLoading(true);
    setError('');
    try {
      const [listRes, prefRes] = await Promise.all([
        notificationApi.list({ page: 1, page_size: 50 }),
        notificationApi.preferences(),
      ]);
      setItems(listRes.items || []);
      setPrefs(prefRes);
    } catch (err) {
      setError(err.message || 'Unable to load notifications.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleMarkRead = async (id) => {
    await notificationApi.markRead(id);
    setItems((prev) => prev.map((n) => (n.id === id ? { ...n, is_read: true } : n)));
  };

  const handleMarkAll = async () => {
    await notificationApi.markAllRead();
    setItems((prev) => prev.map((n) => ({ ...n, is_read: true })));
  };

  const handleDelete = async (id) => {
    await notificationApi.remove(id);
    setItems((prev) => prev.filter((n) => n.id !== id));
  };

  const togglePref = async (key) => {
    const next = { ...prefs, [key]: !prefs[key] };
    setPrefs(next);
    await notificationApi.updatePreferences({ [key]: next[key] });
  };

  return (
    <div className="page">
      <div className="page-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div>
          <h1>Notifications</h1>
          <p className="muted">Security alerts, report updates, and platform announcements.</p>
        </div>
        <button type="button" className="btn-secondary" onClick={handleMarkAll}>
          Mark All Read
        </button>
      </div>

      {error && <div className="alert alert-error">{error}</div>}
      {loading && <p className="muted">Loading notifications...</p>}

      <div className="grid-2">
        <div className="card">
          <h2>Inbox</h2>
          {items.length === 0 ? (
            <p className="muted">No notifications yet.</p>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
              {items.map((n) => (
                <div key={n.id} className="feature-card" style={{ opacity: n.is_read ? 0.72 : 1 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', gap: '0.5rem' }}>
                    <strong>{n.title}</strong>
                    <span className="badge badge-info">{n.category}</span>
                  </div>
                  <p style={{ margin: '0.35rem 0' }}>{n.message}</p>
                  <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', marginTop: '0.5rem' }}>
                    {n.action_url && <Link to={n.action_url} className="btn-secondary">Open</Link>}
                    {!n.is_read && (
                      <button type="button" className="btn-secondary" onClick={() => handleMarkRead(n.id)}>
                        Mark Read
                      </button>
                    )}
                    <button type="button" className="btn-ghost" onClick={() => handleDelete(n.id)}>
                      Delete
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="card">
          <h2>Preferences</h2>
          {prefs && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.65rem' }}>
              {Object.entries(prefs).map(([k, val]) => (
                <label key={k}>
                  <input type="checkbox" checked={!!val} onChange={() => togglePref(k)} />{' '}
                  {k.replace(/_/g, ' ')}
                </label>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
