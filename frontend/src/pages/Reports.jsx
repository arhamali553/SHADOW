/**
 * Polished My Reports Page.
 * 44px controls, full-width table, format badges, clean date formatting, aligned buttons.
 */

import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Download, Eye, Plus } from 'lucide-react';
import { analyticsApi, assessmentApi, reportApi } from '../api/apiService';

export default function Reports() {
  const [reports, setReports] = useState([]);
  const [assessments, setAssessments] = useState([]);
  const [analytics, setAnalytics] = useState(null);
  const [search, setSearch] = useState('');
  const [dateFilter, setDateFilter] = useState('all');
  const [title, setTitle] = useState('');
  const [exportFormat, setExportFormat] = useState('pdf');
  const [showHistory, setShowHistory] = useState(false);
  const [loading, setLoading] = useState(true);
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState('');

  const loadData = async (signal) => {
    setLoading(true);
    setError('');
    try {
      const [repList, assessList, summary] = await Promise.all([
        reportApi.list(),
        assessmentApi.list().catch(() => []),
        analyticsApi.summary(30).catch(() => null),
      ]);
      if (!signal?.aborted) {
        setReports(Array.isArray(repList) ? repList : []);
        setAssessments(Array.isArray(assessList) ? assessList : []);
        setAnalytics(summary);
      }
    } catch (err) {
      if (!signal?.aborted) setError(err.message || 'Unable to load your reports.');
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  };

  useEffect(() => {
    const controller = new AbortController();
    loadData(controller.signal);
    return () => controller.abort();
  }, []);

  const handleGenerate = async (e) => {
    e.preventDefault();
    if (!title.trim()) return;
    setCreating(true);
    setError('');
    try {
      await reportApi.generate({
        title: title.trim(),
        report_type: 'comprehensive',
        report_format: exportFormat,
        include_evidence: true,
        include_remediation: true,
        date_range_days: 30,
      });
      setTitle('');
      await loadData();
    } catch (err) {
      setError(err.message || 'Unable to create report.');
    } finally {
      setCreating(false);
    }
  };

  const handleDownload = async (reportId, fallbackName) => {
    try {
      await reportApi.download(reportId, fallbackName);
    } catch (err) {
      setError(err.message || 'Unable to download report.');
    }
  };

  const filtered = reports.filter((r) => {
    const matchesSearch =
      !search.trim() ||
      String(r.title || '').toLowerCase().includes(search.toLowerCase());
    if (!matchesSearch) return false;
    if (dateFilter === 'all' || !r.created_at) return true;
    const days = dateFilter === '7' ? 7 : 30;
    const cutoff = Date.now() - days * 86400000;
    return new Date(r.created_at).getTime() >= cutoff;
  });

  return (
    <div className="page">
      <div className="page-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '16px' }}>
        <div>
          <h1>My Reports</h1>
          <p className="muted">View, search, and download your security reports.</p>
        </div>
        <Link to="/analysis" className="btn-primary">
          <Plus size={16} /> New Analysis
        </Link>
      </div>

      {error && <div className="alert alert-error">{error}</div>}

      <form
        onSubmit={handleGenerate}
        className="card"
        style={{ marginBottom: '24px', display: 'flex', gap: '12px', flexWrap: 'wrap', alignItems: 'center' }}
      >
        <input
          type="text"
          placeholder="New report name..."
          value={title}
          onChange={(e) => setTitle(e.target.value)}
          style={{ flex: '1 1 240px' }}
        />
        <select value={exportFormat} onChange={(e) => setExportFormat(e.target.value)} aria-label="Export format">
          <option value="pdf">PDF</option>
          <option value="html">HTML</option>
          <option value="csv">CSV</option>
          <option value="json">JSON</option>
        </select>
        <button type="submit" className="btn-primary" disabled={creating}>
          {creating ? 'Creating...' : 'Create Report'}
        </button>
      </form>

      <div className="card" style={{ marginBottom: '24px' }}>
        <div style={{ display: 'flex', gap: '12px', flexWrap: 'wrap', marginBottom: '16px', alignItems: 'center' }}>
          <input
            type="text"
            placeholder="Search reports..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            style={{ flex: '1 1 240px' }}
          />
          <select value={dateFilter} onChange={(e) => setDateFilter(e.target.value)} aria-label="Date filter">
            <option value="all">All dates</option>
            <option value="7">Last 7 days</option>
            <option value="30">Last 30 days</option>
          </select>
        </div>

        {loading ? (
          <p className="muted">Loading reports...</p>
        ) : filtered.length === 0 ? (
          <div style={{ padding: '24px 0', textAlign: 'center' }}>
            <p className="muted" style={{ marginBottom: '12px' }}>
              No reports found yet. Create a report above or run a new analysis.
            </p>
            <Link to="/analysis" className="btn-secondary">Start New Analysis</Link>
          </div>
        ) : (
          <div className="table-container">
            <table>
              <thead>
                <tr>
                  <th>Report Name</th>
                  <th>Date</th>
                  <th>Format</th>
                  <th>Summary</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((r) => {
                  const fmt = String(r.report_format || 'pdf').toUpperCase();
                  return (
                    <tr key={r.id}>
                      <td style={{ fontWeight: 500 }}>{r.title}</td>
                      <td>
                        {r.created_at
                          ? new Date(r.created_at).toLocaleDateString(undefined, {
                              year: 'numeric',
                              month: 'short',
                              day: 'numeric',
                            })
                          : '—'}
                      </td>
                      <td><span className="badge badge-info">{fmt}</span></td>
                      <td>{r.vulnerability_count ?? 0} issue(s)</td>
                      <td>
                        <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', alignItems: 'center' }}>
                          <Link to={`/reports/${r.id}`} className="btn-secondary">
                            <Eye size={15} /> View Report
                          </Link>
                          <button
                            type="button"
                            className="btn-primary"
                            onClick={() => handleDownload(r.id, `${r.title || 'report'}.${fmt.toLowerCase()}`)}
                          >
                            <Download size={15} /> Download {fmt}
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="card">
        <button
          type="button"
          className="btn-secondary"
          onClick={() => setShowHistory((v) => !v)}
        >
          {showHistory ? 'Hide Assessment History & Summary' : 'Show Assessment History & Summary'}
        </button>

        {showHistory && (
          <div style={{ marginTop: '16px' }}>
            {analytics && (
              <p className="muted">
                Total Analyses: <strong>{analytics.total_assessments ?? assessments.length}</strong> •
                Total Issues: <strong>{analytics.total_vulnerabilities ?? 0}</strong> •
                Resolved: <strong>{analytics.remediation_progress?.resolved ?? 0}</strong>
              </p>
            )}
            {assessments.length === 0 ? (
              <p className="muted">No previous analyses recorded yet.</p>
            ) : (
              <ul>
                {assessments.slice(0, 10).map((a) => (
                  <li key={a.id}>
                    {a.target_id} — {a.status} ({a.findings_count || 0} findings)
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
