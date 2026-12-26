/**
 * ReconDetail page.
 * Displays detailed reconnaissance results: DNS records, SSL certificate,
 * web technologies, HTTP status, security headers, and findings.
 * Integrates with GET /recon/:id and related sub-endpoints.
 */

import { useState, useEffect } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import { useAuthHook } from '../hooks/useAuth';
import { reconApi } from '../api/apiService';

const SEVERITY_COLORS = {
  critical: '#ff4444',
  high: '#ff6b6b',
  medium: '#ffaa00',
  low: '#4da6ff',
  info: '#a0a0a0',
};

const RECORD_TYPE_ICONS = {
  A: '📍',
  AAAA: '📍',
  MX: '📧',
  TXT: '📄',
  NS: '🌐',
  CNAME: '🔗',
};

export default function ReconDetail() {
  const { user, isAuthenticated } = useAuthHook();
  const navigate = useNavigate();
  const { resultId } = useParams();

  const [result, setResult] = useState(null);
  const [dnsRecords, setDnsRecords] = useState([]);
  const [sslCert, setSslCert] = useState(null);
  const [technologies, setTechnologies] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    loadDetail();
  }, [resultId]);

  const loadDetail = async () => {
    setLoading(true);
    setError(null);
    try {
      const [resultData, dnsData, sslData, techData] = await Promise.all([
        reconApi.get(resultId),
        reconApi.dns(resultId),
        reconApi.ssl(resultId),
        reconApi.technologies(resultId),
      ]);
      setResult(resultData);
      setDnsRecords(dnsData);
      setSslCert(sslData);
      setTechnologies(techData);
    } catch (err) {
      setError(err.message || 'Failed to load reconnaissance details');
    } finally {
      setLoading(false);
    }
  };

  const handleRescan = async () => {
    if (!result) return;
    if (!window.confirm(`Re-scan ${result.target}?`)) return;
    try {
      await reconApi.scan(result.target);
      navigate('/reconnaissance');
    } catch (err) {
      setError(err.message || 'Re-scan failed');
    }
  };

  if (!isAuthenticated || !user) return null;

  if (loading) {
    return (
      <div className="page">
        <div className="page-header"><h1>Loading Reconnaissance…</h1></div>
      </div>
    );
  }

  if (!result) {
    return (
      <div className="page">
        <div className="page-header"><h1>Reconnaissance Not Found</h1></div>
        <div className="card">
          <p>{error || 'Result not found or you do not have access to it.'}</p>
          <button className="btn btn-primary" onClick={() => navigate('/reconnaissance')}>
            Back to Reconnaissance
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="page">
      <div className="page-header">
        <h1>Reconnaissance Results</h1>
        <p>
          Target: <strong>{result.target}</strong>{' '}
          <span style={{ color: '#00ff88', marginLeft: '0.5rem' }}>
            {result.ip_address || 'No IP resolved'}
          </span>
        </p>
      </div>

      {error && <div className="error-message">{error}</div>}

      <div className="dashboard-grid">
        {/* Summary Cards */}
        <div className="card summary-card" style={{ gridColumn: 'span 2' }}>
          <h2>Scan Summary</h2>
          <div className="stat-grid">
            <div className="stat-item">
              <span className="stat-label">DNS Records</span>
              <span className="stat-value">{result.dns_record_count || 0}</span>
            </div>
            <div className="stat-item">
              <span className="stat-label">SSL Certificate</span>
              <span className="stat-value" style={{ color: result.has_ssl ? '#00cc66' : '#a0a0a0' }}>
                {result.has_ssl ? 'Found' : 'None'}
              </span>
            </div>
            <div className="stat-item">
              <span className="stat-label">Technologies</span>
              <span className="stat-value">{result.technology_count || 0}</span>
            </div>
            <div className="stat-item">
              <span className="stat-label">HTTP Status</span>
              <span className="stat-value">{result.http_status || '—'}</span>
            </div>
            <div className="stat-item">
              <span className="stat-label">Findings</span>
              <span className="stat-value" style={{ color: '#ff4444' }}>
                {result.findings_count || 0}
              </span>
            </div>
            <div className="stat-item">
              <span className="stat-label">Scanned</span>
              <span className="stat-value">
                {result.created_at ? new Date(result.created_at).toLocaleString() : '—'}
              </span>
            </div>
          </div>
        </div>

        {/* DNS Records */}
        <div className="card">
          <h2>DNS Records ({dnsRecords.length})</h2>
          {dnsRecords.length === 0 ? (
            <div className="empty-state">
              <span className="empty-icon">📋</span>
              <p>No DNS records found.</p>
            </div>
          ) : (
            <table className="targets-table">
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Name</th>
                  <th>Value</th>
                  <th>TTL</th>
                </tr>
              </thead>
              <tbody>
                {dnsRecords.map((r) => (
                  <tr key={`${r.record_type}-${r.value}`}>
                    <td>
                      <span className="record-type-badge">
                        {RECORD_TYPE_ICONS[r.record_type] || '📋'} {r.record_type}
                      </span>
                    </td>
                    <td>{r.name}</td>
                    <td style={{ maxWidth: '300px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {r.value}
                    </td>
                    <td>{r.ttl !== null && r.ttl !== undefined ? r.ttl : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

        {/* SSL Certificate */}
        <div className="card">
          <h2>SSL/TLS Certificate</h2>
          {!sslCert ? (
            <div className="empty-state">
              <span className="empty-icon">🔒</span>
              <p>No SSL certificate found.</p>
              <p className="empty-detail">
                The target may not support HTTPS or the certificate could not be retrieved.
              </p>
            </div>
          ) : (
            <div className="ssl-info">
              <div className="info-row">
                <span className="info-label">Domain</span>
                <span className="info-value">{sslCert.domain}</span>
              </div>
              <div className="info-row">
                <span className="info-label">Issuer</span>
                <span className="info-value">{sslCert.issuer || '—'}</span>
              </div>
              <div className="info-row">
                <span className="info-label">Subject</span>
                <span className="info-value">{sslCert.subject || '—'}</span>
              </div>
              <div className="info-row">
                <span className="info-label">Valid</span>
                <span className={`info-value ${sslCert.is_valid ? 'active' : 'inactive'}`}>
                  {sslCert.is_valid ? 'Yes' : 'No'}
                </span>
              </div>
              <div className="info-row">
                <span className="info-label">Expires</span>
                <span className="info-value">
                  {sslCert.expiration_date ? new Date(sslCert.expiration_date).toLocaleDateString() : '—'}
                </span>
              </div>
              <div className="info-row">
                <span className="info-label">Days Until Expiry</span>
                <span className="info-value">
                  {sslCert.days_until_expiry !== null && sslCert.days_until_expiry !== undefined
                    ? sslCert.days_until_expiry
                    : '—'}
                </span>
              </div>
            </div>
          )}
        </div>

        {/* Web Technologies */}
        <div className="card">
          <h2>Web Technologies ({technologies.length})</h2>
          {technologies.length === 0 ? (
            <div className="empty-state">
              <span className="empty-icon">🛠️</span>
              <p>No web technologies detected.</p>
            </div>
          ) : (
            <div className="tech-list">
              {technologies.map((t) => (
                <div className="tech-item" key={t.name}>
                  <span className="tech-name">{t.name}</span>
                  {t.version && <span className="tech-version">v{t.version}</span>}
                  <span className="tech-confidence" style={{ color: SEVERITY_COLORS[t.confidence >= 0.8 ? 'high' : t.confidence >= 0.5 ? 'medium' : 'low'] }}>
                    {(t.confidence * 100).toFixed(0)}% confidence
                  </span>
                  <p className="tech-evidence">{t.evidence}</p>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Security Headers */}
        <div className="card">
          <h2>Security Headers</h2>
          <div className="headers-list">
            {Object.entries(result.security_headers || {}).length === 0 ? (
              <div className="empty-state">
                <span className="empty-icon">📋</span>
                <p>No security headers detected.</p>
              </div>
            ) : (
              Object.entries(result.security_headers || {}).map(([key, value]) => (
                <div className="header-item" key={key}>
                  <span className="header-name">{key}</span>
                  <span className="header-value">{value}</span>
                </div>
              ))
            )}
            {result.missing_security_headers && result.missing_security_headers.length > 0 && (
              <div className="missing-headers">
                <h3>Missing Recommended Headers</h3>
                <ul>
                  {result.missing_security_headers.map((h) => (
                    <li key={h}>
                      <span className="missing-badge">Missing</span> {h}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        </div>

        {/* Findings */}
        <div className="card findings-card">
          <h2>Findings ({result.findings_count || 0})</h2>
          {result.findings_count === 0 || !result.findings ? (
            <div className="empty-state">
              <span className="empty-icon">✅</span>
              <p>No security findings.</p>
            </div>
          ) : (
            <table className="targets-table">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Title</th>
                  <th>Description</th>
                  <th>Remediation</th>
                </tr>
              </thead>
              <tbody>
                {result.findings
                  .slice()
                  .sort(
                    (a, b) =>
                      ['critical', 'high', 'medium', 'low', 'info'].indexOf(a.severity) -
                      ['critical', 'high', 'medium', 'low', 'info'].indexOf(b.severity)
                  )
                  .map((f) => (
                    <tr key={f.title}>
                      <td>
                        <span
                          className="severity-badge"
                          style={{ color: SEVERITY_COLORS[f.severity] || '#a0a0a0' }}
                        >
                          {f.severity.charAt(0).toUpperCase() + f.severity.slice(1)}
                        </span>
                      </td>
                      <td>{f.title}</td>
                      <td>{f.description}</td>
                      <td style={{ maxWidth: '300px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {f.remediation}
                      </td>
                    </tr>
                  ))}
              </tbody>
            </table>
          )}
        </div>

        {/* Actions */}
        <div className="card" style={{ gridColumn: 'span 2' }}>
          <h2>Actions</h2>
          <div className="form-actions">
            <button
              className="btn btn-primary"
              onClick={handleRescan}
              disabled={loading}
            >
              {loading ? 'Scanning…' : 'Re-scan Target'}
            </button>
            <button
              className="btn btn-secondary"
              onClick={() => navigate('/reconnaissance')}
            >
              Back to Reconnaissance
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
