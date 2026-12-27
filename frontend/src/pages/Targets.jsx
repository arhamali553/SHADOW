/**
 * Targets page.
 * Manages registered assessment targets with scope verification.
 * Integrates with GET/POST/DELETE /targets endpoints.
 */

import { useState, useEffect } from 'react';
import { useAuthHook } from '../hooks/useAuth';
import { targetApi } from '../api/apiService';

export default function Targets() {
  const { user, isAuthenticated } = useAuthHook();
  const [targets, setTargets] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [formData, setFormData] = useState({
    host: '',
    port: 443,
    protocol: 'https',
    description: '',
  });
  const [formErrors, setFormErrors] = useState({});
  const [submitError, setSubmitError] = useState(null);
  const [creating, setCreating] = useState(false);

  useEffect(() => {
    loadTargets();
  }, []);

  const loadTargets = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await targetApi.list();
      setTargets(data);
    } catch (err) {
      setError(err.message || 'Failed to load targets');
    } finally {
      setLoading(false);
    }
  };

  const handleChange = (e) => {
    const { name, value } = e.target;
    setFormData((prev) => ({ ...prev, [name]: value }));
    if (formErrors[name]) {
      setFormErrors((prev) => ({ ...prev, [name]: null }));
    }
    if (submitError) {
      setSubmitError(null);
    }
  };

  const validateForm = () => {
    const errors = {};
    if (!formData.host) errors.host = 'Host is required';
    else if (!/^[a-zA-Z0-9.-]+$/.test(formData.host)) {
      errors.host = 'Enter a valid hostname or IP address';
    }
    if (!formData.port || formData.port < 1 || formData.port > 65535) {
      errors.port = 'Port must be between 1 and 65535';
    }
    if (!formData.protocol) errors.protocol = 'Protocol is required';
    setFormErrors(errors);
    return Object.keys(errors).length === 0;
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!validateForm()) return;

    setCreating(true);
    setSubmitError(null);
    try {
      await targetApi.create({
        host: formData.host,
        port: parseInt(formData.port, 10),
        protocol: formData.protocol,
        description: formData.description,
      });
      setFormData({ host: '', port: 443, protocol: 'https', description: '' });
      await loadTargets();
    } catch (err) {
      setSubmitError(
        err.message || 'Failed to register target. Ensure the host is authorized.'
      );
    } finally {
      setCreating(false);
    }
  };

  const handleDelete = async (targetId, row) => {
    if (!window.confirm('Are you sure you want to delete this target?')) return;
    try {
      await targetApi.remove(targetId);
      if (row?.isConnected && !matchMedia('(prefers-reduced-motion: reduce)').matches) {
        await row.animate({opacity:[1,0],translate:['0','-8px']},{duration:140,fill:'forwards'}).finished.catch(() => {});
      }
      await loadTargets();
    } catch (err) {
      setError(err.message || 'Failed to delete target');
    }
  };

  if (!isAuthenticated || !user) return null;

  return (
    <div className="page">
      <div className="page-header">
        <h1>Target Management</h1>
        <p>
          Register targets authorized for security assessment. Only hosts in the
          server's allowed targets list may be assessed.
        </p>
      </div>

      {error && <div className="error-message">{error}</div>}

      <div className="card">
        <h2>Register New Target</h2>
        {submitError && <div className="error-message">{submitError}</div>}
        <form onSubmit={handleSubmit} className="auth-form">
          <div className="form-group">
            <label htmlFor="host">Host (hostname or IP)</label>
            <input
              type="text"
              id="host"
              name="host"
              value={formData.host}
              onChange={handleChange}
              placeholder="127.0.0.1"
              error={!!formErrors.host}
              maxLength={253}
            />
            {formErrors.host && <span className="field-error">{formErrors.host}</span>}
            <span className="password-hint">
              Only authorized local development targets are permitted.
            </span>
          </div>

          <div className="form-group">
            <label htmlFor="port">Port</label>
            <input
              type="number"
              id="port"
              name="port"
              value={formData.port}
              onChange={handleChange}
              placeholder="443"
              error={!!formErrors.port}
              min={1}
              max={65535}
            />
            {formErrors.port && <span className="field-error">{formErrors.port}</span>}
          </div>

          <div className="form-group">
            <label htmlFor="protocol">Protocol</label>
            <select
              id="protocol"
              name="protocol"
              value={formData.protocol}
              onChange={handleChange}
              error={!!formErrors.protocol}
            >
              <option value="https">HTTPS</option>
              <option value="http">HTTP</option>
            </select>
            {formErrors.protocol && <span className="field-error">{formErrors.protocol}</span>}
          </div>

          <div className="form-group">
            <label htmlFor="description">Description (optional)</label>
            <input
              type="text"
              id="description"
              name="description"
              value={formData.description}
              onChange={handleChange}
              placeholder="Local development server"
              maxLength={500}
            />
          </div>

          <button type="submit" className="btn btn-primary" disabled={creating}>
            {creating ? 'Registering...' : 'Register Target'}
          </button>
        </form>
      </div>

      <div className="card">
        <h2>Registered Targets</h2>
        {loading ? (
          <div className="empty-state" style={{ padding: '2rem' }}>
            <p>Loading targets...</p>
          </div>
        ) : targets.length === 0 ? (
          <div className="empty-state">
            <span className="empty-icon">🎯</span>
            <p>No targets registered yet.</p>
            <p className="empty-detail">
              Register a target above to begin security assessments.
            </p>
          </div>
        ) : (
          <table className="targets-table">
            <thead>
              <tr>
                <th>Host</th>
                <th>Port</th>
                <th>Protocol</th>
                <th>Description</th>
                <th>Registered</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {targets.map((target) => (
                <tr key={target.id}>
                  <td>{target.host}</td>
                  <td>{target.port}</td>
                  <td>{target.protocol.toUpperCase()}</td>
                  <td>{target.description || '—'}</td>
                  <td>
                    {target.created_at
                      ? new Date(target.created_at).toLocaleString()
                      : '—'}
                  </td>
                  <td>
                    <button
                      className="btn btn-danger"
                      onClick={e => handleDelete(target.id, e.currentTarget.closest('tr'))}
                    >
                      Delete
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
