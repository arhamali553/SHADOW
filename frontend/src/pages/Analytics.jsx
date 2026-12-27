import { Counter } from '../components/Motion';
/**
 * Analytics page.
 * Analytics dashboard with charts, severity distribution,
 * historical trends, assessment comparison, and remediation progress.
 * Integrates with GET /reports/analytics/* endpoints.
 */

import { useState, useEffect } from 'react';
import { useAuthHook } from '../hooks/useAuth';
import { analyticsApi } from '../api/apiService';

const SEVERITY_COLORS = {
  critical: '#ff4444',
  high: '#ff6b6b',
  medium: '#ffaa00',
  low: '#4da6ff',
  info: '#a0a0a0',
};

export default function Analytics() {
  const { user, isAuthenticated } = useAuthHook();
  const [summary, setSummary] = useState(null);
  const [severityDist, setSeverityDist] = useState(null);
  const [trends, setTrends] = useState(null);
  const [comparison, setComparison] = useState(null);
  const [remediation, setRemediation] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [days, setDays] = useState(30);
  const [comparisonTarget, setComparisonTarget] = useState('');

  useEffect(() => {
    loadAllAnalytics();
  }, [days, comparisonTarget]);

  const loadAllAnalytics = async () => {
    setLoading(true);
    setError(null);
    try {
      const [summaryData, severityData, trendsData, remediationData] =
        await Promise.all([
          analyticsApi.summary(days),
          analyticsApi.severityDistribution(days),
          analyticsApi.trends('weekly', days),
          analyticsApi.remediationProgress(days),
        ]);
      setSummary(summaryData);
      setSeverityDist(severityData);
      setTrends(trendsData);
      setRemediation(remediationData);
    } catch (err) {
      setError(err.message || 'Failed to load analytics data');
    } finally {
      setLoading(false);
    }
  };

  const loadComparison = async () => {
    if (!comparisonTarget) return;
    try {
      const data = await analyticsApi.comparison(comparisonTarget, days);
      setComparison(data);
    } catch (err) {
      // Comparison target may not have data - that's OK
      setComparison(null);
    }
  };

  const severityColors = {
    critical: '#ff4444',
    high: '#ff6b6b',
    medium: '#ffaa00',
    low: '#4da6ff',
    info: '#a0a0a0',
  };

  if (!isAuthenticated || !user) return null;

  return (
    <div className="page">
      <div className="page-header">
        <h1>Analytics Dashboard</h1>
        <p>
          View vulnerability severity distribution, historical trends,
          assessment comparisons, and remediation progress.
        </p>
      </div>

      {error && <div className="error-message">{error}</div>}

      {/* Controls */}
      <div className="card filter-card">
        <h2>Controls</h2>
        <div className="control-row" style={{ display: 'flex', gap: '1rem', flexWrap: 'wrap', alignItems: 'end' }}>
          <div className="form-group">
            <label>Time Range (days)</label>
            <select
              value={days}
              onChange={(e) => setDays(parseInt(e.target.value))}
            >
              {[7, 30, 90, 180, 365].map((d) => (
                <option key={d} value={d}>{d} days</option>
              ))}
            </select>
          </div>
          <div className="form-group" style={{ flex: 1, minWidth: '250px' }}>
            <label>Comparison Target</label>
            <input
              type="text"
              placeholder="e.g. 127.0.0.1"
              value={comparisonTarget}
              onChange={(e) => setComparisonTarget(e.target.value)}
            />
            <button
              className="btn btn-secondary"
              onClick={() => {
                if (comparisonTarget) loadComparison();
              }}
              disabled={!comparisonTarget}
            >
              Load Comparison
              {comparisonTarget && comparison === null && (
                <span style={{ fontSize: '0.8rem', color: '#a0a0a0', marginLeft: '0.5rem' }}>
                  (no data)
                </span>
              )}
            </button>
          </div>
        </div>
      </div>

      {/* Summary Cards */}
      <div className="card summary-card" style={{ gridColumn: 'span 2' }}>
        <h2>Overview</h2>
        <div className="stat-grid">
          <div className="stat-item">
            <span className="stat-label">Total Vulnerabilities</span>
            <span className="stat-value"><Counter value={summary?.total_vulnerabilities || 0}/></span>
          </div>
          <div className="stat-item">
            <span className="stat-label">Total Assessments</span>
            <span className="stat-value"><Counter value={summary?.total_assessments || 0}/></span>
          </div>
          <div className="stat-item">
            <span className="stat-label">Critical</span>
            <span className="stat-value" style={{ color: SEVERITY_COLORS.critical }}>
              <Counter value={summary?.severity_distribution?.critical || 0}/>
            </span>
          </div>
          <div className="stat-item">
            <span className="stat-label">High</span>
            <span className="stat-value" style={{ color: SEVERITY_COLORS.high }}>
              <Counter value={summary?.severity_distribution?.high || 0}/>
            </span>
          </div>
          <div className="stat-item">
            <span className="stat-label">Medium</span>
            <span className="stat-value" style={{ color: SEVERITY_COLORS.medium }}>
              <Counter value={summary?.severity_distribution?.medium || 0}/>
            </span>
          </div>
          <div className="stat-item">
            <span className="stat-label">Low</span>
            <span className="stat-value" style={{ color: SEVERITY_COLORS.low }}>
              <Counter value={summary?.severity_distribution?.low || 0}/>
            </span>
          </div>
          <div className="stat-item">
            <span className="stat-label">Informational</span>
            <span className="stat-value" style={{ color: SEVERITY_COLORS.info }}>
              <Counter value={summary?.severity_distribution?.info || 0}/>
            </span>
          </div>
        </div>
      </div>

      {/* Severity Distribution Chart */}
      <div className="card" style={{ gridColumn: 'span 2' }}>
        <h2>Severity Distribution</h2>
        {severityDist && severityDist.total > 0 ? (
          <div className="chart-bars" style={{ marginTop: '1rem' }}>
            {['critical', 'high', 'medium', 'low', 'info'].map((sev) => {
              const count = severityDist[sev]?.count || 0;
              const pct = severityDist.total > 0 ? (count / severityDist.total) * 100 : 0;
              return (
                <div key={sev} className="chart-bar">
                  <span className="chart-label" style={{ color: SEVERITY_COLORS[sev] }}>
                    {sev.charAt(0).toUpperCase() + sev.slice(1)}
                  </span>
                  <div className="chart-bar-track">
                    <div
                      className="chart-bar-fill"
                      style={{
                        width: `${pct}%`,
                        backgroundColor: SEVERITY_COLORS[sev],
                      }}
                    />
                  </div>
                  <span className="chart-value">{count} ({pct.toFixed(1)}%)</span>
                </div>
              );
            })}
          </div>
        ) : (
          <div className="empty-state" style={{ padding: '1.5rem' }}>
            <p>No severity data available for the selected time range.</p>
          </div>
        )}
      </div>

      {/* Trend Analysis */}
      <div className="card" style={{ gridColumn: 'span 2' }}>
        <h2>Assessment Trends</h2>
        {trends && trends.data_points && trends.data_points.length > 0 ? (
          <div className="chart-bars" style={{ marginTop: '1rem' }}>
            {trends.data_points.map((dp) => (
              <div key={dp.date} className="chart-bar">
                <span className="chart-label">{dp.date}</span>
                <div className="chart-bar-track">
                  <div
                    className="chart-bar-fill"
                    style={{
                      width: `${(dp.count / Math.max(1, ...trends.data_points.map(d => d.total))) * 100}%`,
                      backgroundColor: '#4da6ff',
                    }}
                  />
                </div>
                <span className="chart-value">{dp.total}</span>
              </div>
            ))}
          </div>
        ) : (
          <div className="empty-state" style={{ padding: '1.5rem' }}>
            <p>No trend data available for the selected time range.</p>
          </div>
        )}
      </div>

      {/* Remediation Progress */}
      <div className="card" style={{ gridColumn: 'span 2' }}>
        <h2>Remediation Progress</h2>
        {remediation ? (
          <div className="progress-card">
            <div className="progress-item">
              <span className="progress-label">Total</span>
              <span className="progress-value">{remediation.total_vulnerabilities}</span>
            </div>
            <div className="progress-item">
              <span className="progress-label">Resolved</span>
              <span className="progress-value" style={{ color: '#00cc66' }}>
                {remediation.resolved}
              </span>
            </div>
            <div className="progress-item">
              <span className="progress-label">In Progress</span>
              <span className="progress-value" style={{ color: '#ffaa00' }}>
                {remediation.in_progress}
              </span>
            </div>
            <div className="progress-item">
              <span className="progress-label">Open</span>
              <span className="progress-value" style={{ color: '#a0a0a0' }}>
                {remediation.open}
              </span>
            </div>
            <div className="progress-item">
              <span className="progress-label">Completion</span>
              <span className="progress-value" style={{ color: '#00cc66', fontWeight: 'bold' }}>
                <Counter value={remediation.completion_percentage}/>%
              </span>
            </div>
            <div style={{ marginTop: '1rem', backgroundColor: '#1a1a1a', border: '1px solid #2a2a2a', borderRadius: '4px', height: '20px', overflow: 'hidden' }}>
              <div
                style={{
                  width: `${remediation.completion_percentage}%`,
                  height: '100%',
                  backgroundColor: '#00cc66',
                  transition: 'width 0.5s ease',
                }}
              />
            </div>
          </div>
        ) : (
          <div className="empty-state" style={{ padding: '1.5rem' }}>
            <p>No remediation data available.</p>
          </div>
        )}
      </div>

      {/* Comparison Data */}
      {comparison && comparison.assessments && comparison.assessments.length > 0 && (
        <div className="card" style={{ gridColumn: 'span 2' }}>
          <h2>Assessment Comparison: {comparison.target}</h2>
          <div className="comparison-table">
            <table className="targets-table">
              <thead>
                <tr>
                  <th>Date</th>
                  <th>Total</th>
                  <th>New</th>
                  <th>Recurring</th>
                  <th>Resolved</th>
                </tr>
              </thead>
              <tbody>
                {comparison.assessments.map((a) => (
                  <tr key={a.date}>
                    <td>{a.date}</td>
                    <td>{a.total}</td>
                    <td>{a.new}</td>
                    <td>{a.recurring}</td>
                    <td>{a.resolved}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="admin-note" style={{ marginTop: '0.5rem' }}>
            <span className="admin-badge">Comparison</span>
            New: {comparison.new_vulnerabilities}, Recurring: {comparison.recurring_vulnerabilities}, Resolved: {comparison.resolved_vulnerabilities}
          </div>
        </div>
      )}

      {/* About */}
      <div className="card info-card" style={{ gridColumn: 'span 2' }}>
        <h2>About Analytics</h2>
        <ul className="feature-list">
          <li>
            <span className="feature-icon">📊</span>
            <span>Severity distribution across all findings</span>
          </li>
          <li>
            <span className="feature-icon">📈</span>
            <span>Historical trend analysis over time</span>
          </li>
          <li>
            <span className="feature-icon">🔄</span>
            <span>Assessment comparison for same target</span>
          </li>
          <li>
            <span className="feature-icon">✅</span>
            <span>Remediation progress tracking</span>
          </li>
          <li>
            <span className="feature-icon">🔒</span>
            <span>All data from actual assessment records</span>
          </li>
        </ul>
      </div>
    </div>
  );
}
