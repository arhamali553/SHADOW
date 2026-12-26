/**
 * Remediation Center — tracks open findings and status updates for authenticated users.
 * Guests can explore the layout and are prompted to sign in to manage real records.
 */

import { useEffect, useState } from 'react';
import { useAuth } from '../context/AuthContext';
import { vulnApi } from '../api/apiService';

export default function RemediationCenter() {
  const { isAuthenticated, openAuthModal } = useAuth();
  const [items, setItems] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!isAuthenticated) return;
    setLoading(true);
    vulnApi
      .list()
      .then((data) => setItems(Array.isArray(data) ? data : []))
      .catch((err) => setError(err.message || 'Unable to load remediation items.'))
      .finally(() => setLoading(false));
  }, [isAuthenticated]);

  const updateStatus = async (id, status) => {
    try {
      await vulnApi.updateStatus(id, status, 'Updated via Remediation Center');
      setItems((prev) => prev.map((it) => (it.id === id ? { ...it, status } : it)));
    } catch (err) {
      setError(err.message || 'Unable to update status.');
    }
  };

  if (!isAuthenticated) {
    return (
      <div className="page">
        <div className="page-header">
          <h1>Remediation Center</h1>
          <p className="muted">Track resolution status, priorities, and verification notes.</p>
        </div>
        <div className="card locked-card">
          <p className="muted">Sign in to view and update remediation tasks for your saved findings.</p>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() =>
              openAuthModal({
                mode: 'login',
                reason: 'Sign in to manage remediation tasks and finding statuses.',
                redirectTo: '/remediation',
              })
            }
          >
            Sign In to Manage Remediation
          </button>
        </div>
      </div>
    );
  }

  const resolved = items.filter((i) => i.status === 'resolved').length;
  const pct = items.length ? Math.round((resolved / items.length) * 100) : 0;

  return (
    <div className="page">
      <div className="page-header">
        <h1>Remediation Center</h1>
        <p className="muted">Completion: {pct}% ({resolved} / {items.length} resolved)</p>
      </div>
      {error && <div className="alert alert-error">{error}</div>}
      {loading && <p className="muted">Loading remediation records...</p>}
      <div className="card">
        {items.length === 0 ? (
          <p className="muted">No remediation items yet. Findings from saved assessments will appear here.</p>
        ) : (
          <div className="table-container">
            <table>
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Title</th>
                  <th>Status</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {items.map((item) => (
                  <tr key={item.id}>
                    <td><span className={`badge badge-${item.severity || 'info'}`}>{item.severity || 'info'}</span></td>
                    <td>{item.title}</td>
                    <td>{item.status}</td>
                    <td>
                      <select
                        value={item.status || 'open'}
                        onChange={(e) => updateStatus(item.id, e.target.value)}
                      >
                        <option value="open">Open</option>
                        <option value="under_review">Under Review</option>
                        <option value="confirmed">Confirmed</option>
                        <option value="false_positive">False Positive</option>
                        <option value="resolved">Resolved</option>
                      </select>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
