/**
 * Assessment Detail page.
 * Shows live status panel, findings table with severity filters,
 * and assessment details.
 * Integrates with GET /assessments/:id and GET /assessments/:id/findings.
 */

import { useState, useEffect } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import { useAuthHook } from '../hooks/useAuth';
import { assessmentApi } from '../api/apiService';

const SEVERITY_COLORS = {
  critical: '#ff4444',
  high: '#ff6b6b',
  medium: '#ffaa00',
  low: '#4da6ff',
  info: '#a0a0a0',
};

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];

export default function AssessmentDetail() {
  const { user, isAuthenticated } = useAuthHook();
  const navigate = useNavigate();
  const { assessmentId } = useParams();

  const [assessment, setAssessment] = useState(null);
  const [findings, setFindings] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  [, setRefreshing] = useState(false);
  const [severityFilter, setSeverityFilter] = useState('all');

  useEffect(() => {
    loadAssessment();
  }, [assessmentId]);

  const loadAssessment = async () => {
    setLoading(true);
    setError(null);
    try {
      const [assessmentData, findingsData] = await Promise.all([
        assessmentApi.get(assessmentId),
        assessmentApi.findings(assessmentId),
      ]);
      setAssessment(assessmentData);
      setFindings(findingsData);
    } catch (err) {
      setError(err.message || 'Failed to load assessment');
    } finally {
      setLoading(false);
    }
  };

  const handleRefresh = async () => {
    setRefreshing(true);
    await loadAssessment();
    setRefreshing(false);
  };

  const handleCancel = async () => {
    if (!window.confirm('Cancel this assessment?')) return;
    try {
      await assessmentApi.cancel(assessmentId);
      await loadAssessment();
    } catch (err) {
      setError(err.message || 'Failed to cancel assessment');
    }
  };

  const filteredFindings = findings.filter(
    (f) => severityFilter === 'all' || f.severity === severityFilter
  );

  const severityCounts = findings.reduce(
    (acc, f) => {
      acc[f.severity] = (acc[f.severity] || 0) + 1;
      return acc;
    },
    {}
  );

  const statusBadge = (status) => {
    const colors = {
      pending: '#ffaa00',
      running: '#4da6ff',
      completed: '#00cc66',
      failed: '#ff4444',
      cancelled: '#a0a0a0',
    };
    return (
      <span
        className="status-badge"
        style={{
          color: colors[status] || '#a0a0a0',
          backgroundColor: 'rgba(0,0,0,0.2)',
          padding: '0.25rem 0.75rem',
          borderRadius: '12px',
          fontSize: '0.8rem',
          fontWeight: 600,
          textTransform: 'uppercase',
          letterSpacing: '0.5px',
          border: `1px solid ${colors[status] || '#a0a0a0'}33`,
        }}
      >
        {status.charAt(0).toUpperCase() + status.slice(1)}
      </span>
    );
  };

  if (!isAuthenticated || !user) return null;

  if (loading) {
    return (
      <div className="page">
        <div className="page-header"><h1>Loading Assessment…</h1></div>
      </div>
    );
  }

  if (!assessment) {
    return (
      <div className="page">
        <div className="page-header"><h1>Assessment Not Found</h1></div>
        <div className="card">
          <p>{error || 'Assessment not found or you do not have access to it.'}</p>
          <button className="btn btn-primary" onClick={() => navigate('/assessments')}>
            Back to Assessments
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="page">
      <div className="page-header">
        <h1>Assessment Details</h1>
        <p>
          Assessment <strong>{assessment.id.slice(0, 8)}…</strong> for target{' '}
          <strong>{assessment.target_id}</strong>
        </p>
      </div>

      {error && <div className="error-message">{error}</div>}

      {/* Live Status Panel */}
      <div className="card status-panel">
        <h2>Live Status</h2>
        <div className="status-grid">
          <div className="status-item">
            <span className="status-label">Status</span>
            {statusBadge(assessment.status)}
          </div>
          <div className="status-item">
            <span className="status-label">Findings</span>
            <span className="status-value">{assessment.findings_count || 0}</span>
          </div>
          <div className="status-item">
            <span className="status-label">Created</span>
            <span className="status-value">
              {assessment.created_at
                ? new Date(assessment.created_at).toLocaleString()
                : '—'}
            </span>
          </div>
          <div className="status-item">
            <span className="status-label">Started</span>
            <span className="status-value">
              {assessment.started_at
                ? new Date(assessment.started_at).toLocaleString()
                : '—'}
            </span>
          </div>
          <div className="status-item">
            <span className="status-label">Completed</span>
            <span className="status-value">
              {assessment.completed_at
                ? new Date(assessment.completed_at).toLocaleString()
                : '—'}
            </span>
          </div>
          <div className="status-item">
            <span className="status-label">Target</span>
            <span className="status-value">{assessment.target_id}</span>
          </div>
        </div>
        {assessment.status === 'failed' && assessment.error_message && (
          <div className="error-message" style={{ marginTop: '1rem' }}>
            Error: {assessment.error_message}
          </div>
        )}
        <div className="status-actions" style={{ marginTop: '1rem', display: 'flex', gap: '0.75rem' }}>
          <button
            className="btn btn-secondary"
            onClick={handleRefresh}
            disabled={setRefreshing}
          >
            {setRefreshing ? 'Refreshing…' : 'Refresh'}
          </button>
          {(assessment.status === 'pending' || assessment.status === 'running') && (
            <button className="btn btn-danger" onClick={handleCancel}>
              Cancel Assessment
            </button>
          )}
        </div>
      </div>

      {/* Findings Table */}
      <div className="card findings-card">
        <div className="findings-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem', flexWrap: 'wrap', gap: '1rem' }}>
          <div>
            <h2>Findings ({filteredFindings.length})</h2>
            <p className="password-hint">
              Passive security header analysis results. No exploitation performed.
            </p>
          </div>
          <div className="severity-filters" style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            <button
              className={`filter-btn ${severityFilter === 'all' ? 'active' : ''}`}
              onClick={() => setSeverityFilter('all')}
            >
              All
            </button>
            {SEVERITY_ORDER.map((sev) => (
              <button
                key={sev}
                className={`filter-btn ${severityFilter === sev ? 'active' : ''}`}
                onClick={() => setSeverityFilter(sev)}
                style={{
                  color: SEVERITY_COLORS[sev],
                  borderColor: `${SEVERITY_COLORS[sev]}44`,
                }}
              >
                {sev.charAt(0).toUpperCase() + sev.slice(1)}
                {` (${severityCounts[sev] || 0})`}
              </button>
            ))}
          </div>
        </div>

        {filteredFindings.length === 0 ? (
          <div className="empty-state">
            <span className="empty-icon">📋</span>
            <p>
              {severityFilter === 'all'
                ? 'No findings yet.'
                : `No {severityFilter} findings.`}
            </p>
            {severityFilter !== 'all' && (
              <button className="btn btn-secondary" onClick={() => setSeverityFilter('all')}>
                Show All
              </button>
            )}
          </div>
        ) : (
          <table className="targets-table">
            <thead>
              <tr>
                <th>Severity</th>
                <th>Title</th>
                <th>Description</th>
                <th>Evidence</th>
                <th>Remediation</th>
                <th>Timestamp</th>
              </tr>
            </thead>
            <tbody>
              {filteredFindings
                .sort(
                  (a, b) =>
                    SEVERITY_ORDER.indexOf(a.severity) -
                    SEVERITY_ORDER.indexOf(b.severity)
                )
                .map((f) => (
                  <tr key={f.id}>
                    <td>
                      <span
                        className="severity-badge"
                        style={{
                          color: SEVERITY_COLORS[f.severity],
                          fontWeight: 600,
                          textTransform: 'uppercase',
                          fontSize: '0.8rem',
                        }}
                      >
                        {f.severity}
                      </span>
                    </td>
                    <td>
                      <strong>{f.title}</strong>
                    </td>
                    <td>{f.description}</td>
                    <td style={{ maxWidth: '300px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {f.evidence}
                    </td>
                    <td style={{ maxWidth: '300px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {f.remediation}
                    </td>
                    <td>
                      {f.timestamp
                        ? new Date(f.timestamp).toLocaleString()
                        : '—'}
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
