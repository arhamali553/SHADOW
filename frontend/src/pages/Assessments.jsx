/**
 * Assessments page.
 * Lists all assessments with status, supports creating new assessments
 * and cancelling running ones.
 * Integrates with GET/POST /assessments and POST /assessments/:id/cancel.
 */

import { useState, useEffect } from 'react';
import { useAuthHook } from '../hooks/useAuth';
import { assessmentApi, targetApi } from '../api/apiService';

const STATUS_COLORS = {
  pending: '#ffaa00',
  running: '#4da6ff',
  completed: '#00cc66',
  failed: '#ff4444',
  cancelled: '#a0a0a0',
};

export default function Assessments() {
  const { user, isAuthenticated } = useAuthHook();
  const [assessments, setAssessments] = useState([]);
  const [targets, setTargets] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  [, setCreating] = useState(false);
  const [newTargetId, setNewTargetId] = useState('');

  useEffect(() => {
    loadData();
  }, []);

  const loadData = async () => {
    setLoading(true);
    setError(null);
    try {
      const [assessmentsData, targetsData] = await Promise.all([
        assessmentApi.list(),
        targetApi.list(),
      ]);
      setAssessments(assessmentsData);
      setTargets(targetsData);
    } catch (err) {
      setError(err.message || 'Failed to load assessments');
    } finally {
      setLoading(false);
    }
  };

  const handleCreate = async () => {
    if (!newTargetId) return;
    setCreating(true);
    setError(null);
    try {
      await assessmentApi.create(newTargetId);
      setNewTargetId('');
      await loadData();
    } catch (err) {
      setError(err.message || 'Failed to create assessment');
    } finally {
      setCreating(false);
    }
  };

  const handleCancel = async (assessmentId) => {
    if (!window.confirm('Cancel this assessment?')) return;
    try {
      await assessmentApi.cancel(assessmentId);
      await loadData();
    } catch (err) {
      setError(err.message || 'Failed to cancel assessment');
    }
  };

  const statusBadge = (status) => (
    <span
      className="status-badge"
      style={{ color: STATUS_COLORS[status] || '#a0a0a0' }}
    >
      {status.charAt(0).toUpperCase() + status.slice(1)}
    </span>
  );

  if (!isAuthenticated || !user) return null;

  return (
    <div className="page">
      <div className="page-header">
        <h1>Assessments</h1>
        <p>
          Create and manage security assessments. Assessments run asynchronously
          in the background.
        </p>
      </div>

      {error && <div className="error-message">{error}</div>}

      <div className="card">
        <h2>Create New Assessment</h2>
        <div className="form-group" style={{ display: 'flex', gap: '1rem', maxWidth: '500px' }}>
          <select
            value={newTargetId}
            onChange={(e) => setNewTargetId(e.target.value)}
            className="form-select"
          >
            <option value="">Select a target</option>
            {targets.map((t) => (
              <option key={t.id} value={t.id}>
                {t.host}:{t.port} ({t.protocol.toUpperCase()})
              </option>
            ))}
          </select>
          <button
            type="button"
            className="btn btn-primary"
            onClick={handleCreate}
            disabled={creating || !newTargetId}
          >
            {creating ? 'Creating...' : 'Create Assessment'}
          </button>
        </div>
        {targets.length === 0 && (
          <p className="password-hint">
            No targets registered. Go to Target Management to add one first.
          </p>
        )}
      </div>

      <div className="card">
        <h2>Assessment History</h2>
        {loading ? (
          <div className="empty-state" style={{ padding: '2rem' }}>
            <p>Loading assessments...</p>
          </div>
        ) : assessments.length === 0 ? (
          <div className="empty-state">
            <span className="empty-icon">📋</span>
            <p>No assessments yet.</p>
            <p className="empty-detail">
              Create an assessment above to begin.
            </p>
          </div>
        ) : (
          <table className="targets-table">
            <thead>
              <tr>
                <th>ID</th>
                <th>Target</th>
                <th>Status</th>
                <th>Findings</th>
                <th>Created</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {assessments.map((a) => (
                <tr key={a.id}>
                  <td>
                    <span className="assessment-id">{a.id.slice(0, 8)}…</span>
                  </td>
                  <td>{a.target_id}</td>
                  <td>{statusBadge(a.status)}</td>
                  <td>{a.findings_count || 0}</td>
                  <td>
                    {a.created_at
                      ? new Date(a.created_at).toLocaleString()
                      : '—'}
                  </td>
                  <td>
                    {a.status === 'pending' || a.status === 'running' ? (
                      <button
                        className="btn btn-danger"
                        onClick={() => handleCancel(a.id)}
                      >
                        Cancel
                      </button>
                    ) : (
                      <span className="password-hint">—</span>
                    )}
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
