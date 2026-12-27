/**
 * ReportDetail page.
 * Displays detailed report information and provides download functionality.
 * Integrates with GET /reports/:id and GET /reports/:id/download.
 */

import { useState, useEffect } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import { useAuthHook } from '../hooks/useAuth';
import { reportApi } from '../api/apiService';

const STATUS_COLORS = {
  pending: '#ffaa00',
  generating: '#4da6ff',
  completed: '#00cc66',
  failed: '#ff4444',
};

export default function ReportDetail() {
  const navigate = useNavigate();
  const { reportId } = useParams();
  const { isAuthenticated } = useAuthHook();

  const [report, setReport] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [downloading, setDownloading] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    setReport(null);
    setLoading(true);
    setError(null);
    reportApi.get(reportId, { signal })
      .then(data => { if (!signal.aborted) setReport(data); })
      .catch(err => { if (!signal.aborted) setError(err.message || 'Failed to load report details'); })
      .finally(() => { if (!signal.aborted) setLoading(false); });

    // On cross-account sign-out, clear private report state and navigate away
    // so a newly signed-in account never sees the previous user's report URL.
    const onSignedOut = () => {
      setReport(null);
      setError(null);
      setLoading(false);
      controller.abort();
      navigate('/dashboard', { replace: true });
    };
    window.addEventListener('shadow:signed-out', onSignedOut);
    return () => {
      controller.abort();
      window.removeEventListener('shadow:signed-out', onSignedOut);
    };
  }, [reportId, navigate, isAuthenticated]);

  const handleDownload = async () => {
    if (!report) return;
    setDownloading(true);
    try {
      await reportApi.download(reportId, 'shadow-report-' + reportId + '.' + (report.report_format || 'pdf'));
    } catch (err) {
      setError(err.message || 'Download failed');
    } finally {
      setDownloading(false);
    }
  };

  const handleDelete = async () => {
    if (!window.confirm('Delete this report?')) return;
    try {
      await reportApi.remove(reportId);
      navigate('/reports');
    } catch (err) {
      setError(err.message || 'Failed to delete report');
    }
  };

  const statusColor = (status) => {
    const colors = {
      pending: '#ffaa00',
      generating: '#4da6ff',
      completed: '#00cc66',
      failed: '#ff4444',
    };
    return colors[status] || '#a0a0a0';
  };


  if (loading) {
    return (
      <div className="page">
        <div className="page-header"><h1>Loading Report…</h1></div>
      </div>
    );
  }

  if (!report) {
    return (
      <div className="page">
        <div className="page-header"><h1>Report Not Found</h1></div>
        <div className="card">
          <p>{error || 'Report not found or you do not have access to it.'}</p>
          <button className="btn btn-primary" onClick={() => navigate('/reports')}>
            Back to Reports
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="page">
      <div className="page-header">
        <h1>Report Details</h1>
        <p>
          <span className="status-badge" style={{ color: statusColor(report.status) }}>
            {report.status.charAt(0).toUpperCase() + report.status.slice(1)}
          </span>
        </p>
      </div>

      {error && <div className="error-message">{error}</div>}

      <div className="dashboard-grid">
        {/* Report Info Card */}
        <div className="card detail-card" style={{ gridColumn: 'span 2' }}>
          <h2>Report Information</h2>
          <div className="info-grid">
            <div className="info-row">
              <span className="info-label">Title</span>
              <span className="info-value">{report.title}</span>
            </div>
            <div className="info-row">
              <span className="info-label">Report ID</span>
              <span className="info-value">{report.id}</span>
            </div>
            <div className="info-row">
              <span className="info-label">Type</span>
              <span className="info-value">{report.report_type || 'comprehensive'}</span>
            </div>
            <div className="info-row">
              <span className="info-label">Format</span>
              <span className="info-value">{report.report_format || 'pdf'}</span>
            </div>
            <div className="info-row">
              <span className="info-label">Target</span>
              <span className="info-value">{report.target || 'All targets'}</span>
            </div>
            <div className="info-row">
              <span className="info-label">Status</span>
              <span className="info-value">
                {report.status.charAt(0).toUpperCase() + report.status.slice(1)}
              </span>
            </div>
            <div className="info-row">
              <span className="info-label">Findings Count</span>
              <span className="info-value">{report.vulnerability_count || 0}</span>
            </div>
            <div className="info-row">
              <span className="info-label">File Size</span>
              <span className="info-value">
                {report.file_size ? (report.file_size / 1024).toFixed(1) + ' KB' : '—'}
              </span>
            </div>
            <div className="info-row">
              <span className="info-label">Created</span>
              <span className="info-value">
                {report.created_at ? new Date(report.created_at).toLocaleString() : '—'}
              </span>
            </div>
            <div className="info-row">
              <span className="info-label">Completed</span>
              <span className="info-value">
                {report.completed_at ? new Date(report.completed_at).toLocaleString() : '—'}
              </span>
            </div>
          </div>
          {report.error_message && (
            <div className="error-message" style={{ marginTop: '1rem' }}>
              Error: {report.error_message}
            </div>
          )}
        </div>

        {/* Findings by Severity */}
        {report.findings_by_severity && Object.keys(report.findings_by_severity).length > 0 && (
          <div className="card summary-card" style={{ gridColumn: 'span 2' }}>
            <h2>Findings by Severity</h2>
            <div className="stat-grid">
              {['critical', 'high', 'medium', 'low', 'info'].map((sev) => {
                const count = report.findings_by_severity[sev] || 0;
                return (
                  <div key={sev} className="stat-item">
                    <span className="stat-label">{sev.charAt(0).toUpperCase() + sev.slice(1)}</span>
                    <span className="stat-value">{count}</span>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {/* Actions */}
        <div className="card" style={{ gridColumn: 'span 2' }}>
          <h2>Actions</h2>
          <div className="form-actions" style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap' }}>
            {report.status === 'completed' && report.file_path ? (
              <button
                className="btn btn-primary"
                onClick={handleDownload}
                disabled={downloading}
              >
                Download Report
              </button>
            ) : (
              <button className="btn btn-secondary" disabled>
                Report Not Ready
              </button>
            )}
            <button
              className="btn btn-secondary"
              onClick={() => navigate('/reports')}
            >
              Back to Reports
            </button>
            <button
              className="btn btn-danger"
              onClick={handleDelete}
            >
              Delete Report
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
