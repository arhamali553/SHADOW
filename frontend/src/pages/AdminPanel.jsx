import { useIndicator } from '../components/Motion';
import { Counter } from '../components/Motion';
/**
 * Polished SHADOW Admin Panel (Admin role only).
 * Full-width responsive tables, themed inputs/dropdowns, Active/Disabled badges,
 * and zero developer-facing API descriptions.
 */

import { useCallback, useEffect, useState } from 'react';
import { adminApi } from '../api/apiService';

const TABS = [
  { id: 'overview', label: 'Overview' },
  { id: 'users', label: 'Users' },
  { id: 'audit', label: 'Activity Logs' },
  { id: 'health', label: 'System Health' },
  { id: 'settings', label: 'Platform Settings' },
];

export default function AdminPanel() {
  const [tab, setTab] = useState('overview');
  const indicator = useIndicator(tab);
  const [dashboard, setDashboard] = useState(null);
  const [usersData, setUsersData] = useState({ items: [], total: 0 });
  const [search, setSearch] = useState('');
  const [roleFilter, setRoleFilter] = useState('');
  const [auditLogs, setAuditLogs] = useState([]);
  const [settings, setSettings] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');

  const loadTab = useCallback(
    async (activeTab) => {
      setLoading(true);
      setError('');
      try {
        if (activeTab === 'overview' || activeTab === 'health') {
          const data = await adminApi.dashboard();
          setDashboard(data);
        } else if (activeTab === 'users') {
          const data = await adminApi.users({
            search: search || undefined,
            role: roleFilter || undefined,
            page: 1,
            page_size: 25,
          });
          setUsersData(data);
        } else if (activeTab === 'audit') {
          const data = await adminApi.auditLogs({ page: 1, page_size: 50 });
          setAuditLogs(data.items || []);
        } else if (activeTab === 'settings') {
          const data = await adminApi.settings();
          setSettings(data);
        }
      } catch (err) {
        setError(err.message || 'Unable to load administration data.');
      } finally {
        setLoading(false);
      }
    },
    [search, roleFilter]
  );

  useEffect(() => {
    loadTab(tab);
  }, [tab, loadTab]);

  const handleRoleChange = async (userId, newRole) => {
    setError('');
    setNotice('');
    try {
      await adminApi.updateRole(userId, newRole);
      setNotice('User role updated.');
      loadTab('users');
    } catch (err) {
      setError(err.message || 'Role update failed.');
    }
  };

  const handleToggleStatus = async (user) => {
    const nextState = !user.is_active;
    const confirmed = window.confirm(
      `${nextState ? 'Activate' : 'Deactivate'} account "${user.username}"?`
    );
    if (!confirmed) return;
    setError('');
    setNotice('');
    try {
      await adminApi.updateStatus(
        user.id,
        nextState,
        nextState ? 'Reactivated by administrator' : 'Deactivated by administrator'
      );
      setNotice(`Account ${nextState ? 'activated' : 'deactivated'}.`);
      loadTab('users');
    } catch (err) {
      setError(err.message || 'Status update failed.');
    }
  };

  const handleSaveSettings = async (e) => {
    e.preventDefault();
    if (!settings) return;
    setError('');
    setNotice('');
    try {
      const updated = await adminApi.updateSettings(settings);
      setSettings(updated);
      setNotice('Platform settings saved.');
    } catch (err) {
      setError(err.message || 'Unable to save settings.');
    }
  };

  const counts = dashboard?.counts || {};
  const health = dashboard?.system_health || {};

  return (
    <div className="page">
      <div className="page-header">
        <h1>Administration</h1>
        <p className="muted">Manage users, roles, activity logs, and platform settings.</p>
      </div>

      <div ref={indicator} className="moving-tabs" style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', marginBottom: '24px' }}>
        {TABS.map((t) => (
          <button
            key={t.id} aria-pressed={tab === t.id}
            type="button"
            className={tab === t.id ? 'btn-primary' : 'btn-secondary'}
            onClick={() => {
              setNotice('');
              setTab(t.id);
            }}
          >
            {t.label}
          </button>
        ))}
      </div>

      {error && <div className="alert alert-error">{error}</div>}
      {notice && <div className="alert alert-info">{notice}</div>}
      {loading && <p className="muted">Loading...</p>}

      {tab === 'overview' && dashboard && (
        <>
          <div className="grid-3" style={{ marginBottom: '24px' }}>
            <div className="card">
              <div className="muted">Total Users</div>
              <div className="status-value"><Counter value={counts.total_users ?? 0}/></div>
            </div>
            <div className="card">
              <div className="muted">Active Accounts</div>
              <div className="status-value"><Counter value={counts.active_users ?? 0}/></div>
            </div>
            <div className="card">
              <div className="muted">Disabled Accounts</div>
              <div className="status-value"><Counter value={counts.disabled_users ?? 0}/></div>
            </div>
            <div className="card">
              <div className="muted">Administrators</div>
              <div className="status-value"><Counter value={counts.admins ?? 0}/></div>
            </div>
            <div className="card">
              <div className="muted">Analysts</div>
              <div className="status-value"><Counter value={counts.analysts ?? 0}/></div>
            </div>
            <div className="card">
              <div className="muted">Analyses / Reports</div>
              <div className="status-value">
                <Counter value={counts.total_assessments ?? 0}/> / <Counter value={counts.total_reports ?? 0}/>
              </div>
            </div>
          </div>

          <div className="card">
            <h2 style={{ marginBottom: '12px' }}>Recent Registrations</h2>
            {(dashboard.recent_registrations || []).length === 0 ? (
              <p className="muted">No recent registrations yet.</p>
            ) : (
              <div className="table-container">
                <table>
                  <thead>
                    <tr>
                      <th>Username</th>
                      <th>Email</th>
                      <th>Role</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {dashboard.recent_registrations.map((u) => (
                      <tr key={u.id}>
                        <td>{u.username}</td>
                        <td>{u.email}</td>
                        <td><span className="badge badge-info">{u.role}</span></td>
                        <td>
                          <span className={`badge ${u.is_active ? 'badge-active' : 'badge-disabled'}`}>
                            {u.is_active ? 'Active' : 'Disabled'}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}

      {tab === 'users' && (
        <div className="card">
          <div style={{ display: 'flex', gap: '12px', flexWrap: 'wrap', marginBottom: '16px', alignItems: 'center' }}>
            <input
              type="text"
              placeholder="Search username or email..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              style={{ flex: '1 1 240px' }}
            />
            <select
              value={roleFilter}
              onChange={(e) => setRoleFilter(e.target.value)}
              aria-label="Filter by role"
            >
              <option value="">All roles</option>
              <option value="admin">Admin</option>
              <option value="analyst">Analyst</option>
              <option value="user">User</option>
            </select>
            <button type="button" className="btn-secondary" onClick={() => loadTab('users')}>
              Refresh
            </button>
          </div>
          <div className="table-container">
            <table>
              <thead>
                <tr>
                  <th>Username</th>
                  <th>Email</th>
                  <th>Role</th>
                  <th>Status</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {usersData.items.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="muted">No matching users found.</td>
                  </tr>
                ) : (
                  usersData.items.map((u) => (
                    <tr key={u.id}>
                      <td>{u.username}</td>
                      <td>{u.email}</td>
                      <td>
                        <select
                          value={u.role}
                          onChange={(e) => handleRoleChange(u.id, e.target.value)}
                          aria-label={`Role for ${u.username}`}
                        >
                          <option value="user">User</option>
                          <option value="analyst">Analyst</option>
                          <option value="admin">Admin</option>
                        </select>
                      </td>
                      <td>
                        <span className={`badge ${u.is_active ? 'badge-active' : 'badge-disabled'}`}>
                          {u.is_active ? 'Active' : 'Disabled'}
                        </span>
                      </td>
                      <td>
                        <button
                          type="button"
                          className="btn-secondary"
                          onClick={() => handleToggleStatus(u)}
                        >
                          {u.is_active ? 'Deactivate' : 'Activate'}
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tab === 'health' && dashboard && (
        <div className="grid-3">
          <div className="card">
            <div className="muted">Application Service</div>
            <div style={{ marginTop: '8px', fontWeight: 600 }}>{health.backend === 'healthy' ? 'Operational' : 'Check Needed'}</div>
          </div>
          <div className="card">
            <div className="muted">Database</div>
            <div style={{ marginTop: '8px', fontWeight: 600 }}>{health.mongodb_connected ? 'Connected' : 'Unavailable'}</div>
          </div>
          <div className="card">
            <div className="muted">Analysis Engine</div>
            <div style={{ marginTop: '8px', fontWeight: 600 }}>{health.native_engine === 'ready' ? 'Ready' : 'Unavailable'}</div>
          </div>
        </div>
      )}

      {tab === 'audit' && (
        <div className="card">
          <h2 style={{ marginBottom: '12px' }}>Activity Logs</h2>
          {auditLogs.length === 0 ? (
            <p className="muted">No administrative activity recorded yet.</p>
          ) : (
            <div className="table-container">
              <table>
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Action</th>
                    <th>Administrator</th>
                    <th>Target</th>
                  </tr>
                </thead>
                <tbody>
                  {auditLogs.map((log) => (
                    <tr key={log.id}>
                      <td>{log.created_at ? new Date(log.created_at).toLocaleString() : '—'}</td>
                      <td>{log.action}</td>
                      <td>{log.actor_email || log.actor_id}</td>
                      <td>{log.target_user_id || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {tab === 'settings' && settings && (
        <form onSubmit={handleSaveSettings} className="card">
          <h2 style={{ marginBottom: '16px' }}>Platform Settings</h2>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '16px', marginBottom: '20px' }}>
            <label style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
              <input
                type="checkbox"
                checked={!!settings.allow_public_registration}
                onChange={(e) => setSettings({ ...settings, allow_public_registration: e.target.checked })}
              />
              Allow new account registration
            </label>
            <label style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
              <input
                type="checkbox"
                checked={!!settings.guest_mode_enabled}
                onChange={(e) => setSettings({ ...settings, guest_mode_enabled: e.target.checked })}
              />
              Allow guest exploration
            </label>
            <div>
              <label htmlFor="max-upload-mb" style={{ display: 'block', marginBottom: '6px' }}>
                Maximum upload size (MB)
              </label>
              <input
                id="max-upload-mb"
                type="number"
                min={1}
                max={20}
                value={settings.max_upload_size_mb ?? 2}
                onChange={(e) => setSettings({ ...settings, max_upload_size_mb: Number(e.target.value) })}
              />
            </div>
            <div>
              <label htmlFor="maintenance-banner" style={{ display: 'block', marginBottom: '6px' }}>
                Notice banner (optional)
              </label>
              <input
                id="maintenance-banner"
                type="text"
                value={settings.maintenance_banner || ''}
                onChange={(e) => setSettings({ ...settings, maintenance_banner: e.target.value })}
                placeholder="Optional message shown to users"
              />
            </div>
          </div>
          <button type="submit" className="btn-primary">Save Settings</button>
        </form>
      )}
    </div>
  );
}
