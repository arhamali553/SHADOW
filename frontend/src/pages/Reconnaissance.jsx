/**
 * Reconnaissance page.
 * Entry point for running reconnaissance scans and viewing scan history.
 * Integrates with POST /recon/scan and GET /recon endpoints.
 * No active scanning is performed - only passive analysis of authorized targets.
 */

import { useState, useEffect } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { useAuthHook } from '../hooks/useAuth';
import { reconApi } from '../api/apiService';

export default function Reconnaissance() {
  const { user } = useAuthHook();
  const navigate = useNavigate();
  const [results, setResults] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [scanTarget, setScanTarget] = useState('');
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState(null);

  useEffect(() => {
    loadResults();
  }, []);

  const loadResults = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await reconApi.list();
      setResults(data);
    } catch (err) {
      setError(err.message || 'Failed to load reconnaissance history');
    } finally {
      setLoading(false);
    }
  };

  const handleScan = async (e) => {
    e.preventDefault();
    if (!scanTarget) return;
    setScanning(true);
    setScanError(null);
    try {
      await reconApi.scan(scanTarget);
      setScanTarget('');
      await loadResults();
    } catch (err) {
      setScanError(err.message || 'Scan failed. Ensure the target is authorized.');
    } finally {
      setScanning(false);
    }
  };

  const handleView = (resultId) => {
    navigate(`/recon/${resultId}`);
  };

  return (
    <div className="page">
      <div className="page-header">
        <h1>Reconnaissance</h1>
        <p>
          Run passive reconnaissance scans against authorized targets. Results
          include DNS records, SSL/TLS certificates, web technologies, and
          security header analysis.
        </p>
      </div>

      {scanError && <div className="error-message">{scanError}</div>}

      <div className="dashboard-grid">
        {/* New Scan Card */}
        <div className="card">
          <h2>New Reconnaissance Scan</h2>
          <p className="password-hint">
            Only targets in the authorized hosts list (127.0.0.1, localhost)
            may be scanned. No active exploitation or brute-force is performed.
          </p>
          <form onSubmit={handleScan} className="auth-form" style={{ maxWidth: '400px' }}>
            <div className="form-group">
              <label htmlFor="scanTarget">Target Host</label>
              <input
                type="text"
                id="scanTarget"
                value={scanTarget}
                onChange={(e) => setScanTarget(e.target.value)}
                placeholder="127.0.0.1"
                required
                maxLength={253}
              />
            </div>
            <button
              type="submit"
              className="btn btn-primary"
              disabled={scanning || !scanTarget}
            >
              {scanning ? 'Scanning…' : 'Start Scan'}
            </button>
          </form>
        </div>

        {/* Scan History */}
        <div className="card" style={{ gridColumn: 'span 2' }}>
          <h2>Scan History ({results.length})</h2>
          {loading ? (
            <div className="empty-state" style={{ padding: '2rem' }}>
              <p>Loading scan history…</p>
            </div>
          ) : results.length === 0 ? (
            <div className="empty-state">
              <span className="empty-icon">🔍</span>
              <p>No reconnaissance scans yet.</p>
              <p className="empty-detail">
                Run your first scan against an authorized local target.
              </p>
            </div>
          ) : (
            <table className="targets-table">
              <thead>
                <tr>
                  <th>Target</th>
                  <th>IP Address</th>
                  <th>DNS Records</th>
                  <th>SSL</th>
                  <th>Technologies</th>
                  <th>Findings</th>
                  <th>Scanned</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {results.map((r) => (
                  <tr key={r.id}>
                    <td>{r.target}</td>
                    <td>{r.ip_address || '—'}</td>
                    <td>{r.dns_record_count || 0}</td>
                    <td>
                      {r.has_ssl ? (
                        <span className="status-badge" style={{ color: '#00cc66' }}>
                          Yes
                        </span>
                      ) : (
                        <span className="password-hint">No</span>
                      )}
                    </td>
                    <td>{r.technology_count || 0}</td>
                    <td>
                      <span className="severity-badge" style={{ color: '#ff4444' }}>
                        {r.findings_count || 0}
                      </span>
                    </td>
                    <td>
                      {r.created_at ? new Date(r.created_at).toLocaleString() : '—'}
                    </td>
                    <td>
                      <button
                        className="btn btn-secondary"
                        onClick={() => handleView(r.id)}
                      >
                        View Details
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      <div className="card info-card" style={{ gridColumn: 'span 2' }}>
        <h2>What is Analyzed</h2>
        <ul className="feature-list">
          <li>
            <span className="feature-icon">📍</span>
            <span>DNS records: A, AAAA, MX, TXT, NS, CNAME</span>
          </li>
          <li>
            <span className="feature-icon">🔒</span>
            <span>SSL/TLS certificate: issuer, subject, expiration, validity</span>
          </li>
          <li>
            <span className="feature-icon">🛠️</span>
            <span>Passive web technology identification from HTTP headers</span>
          </li>
          <li>
            <span className="feature-icon">📋</span>
            <span>HTTP status code and security header analysis</span>
          </li>
          <li>
            <span className="feature-icon">🎯</span>
            <span>Asset inventory and relationship mapping</span>
          </li>
        </ul>
        <div className="admin-note">
          <span className="admin-badge">Scope</span>
          Only authorized local development targets may be scanned. Unauthorized
          network scanning, enumeration, or exploitation is not permitted.
        </div>
      </div>
    </div>
  );
}
