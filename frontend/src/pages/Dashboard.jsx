import { ChartNoAxesColumn, CircleAlert, CircleCheck } from 'lucide-react';
import { Counter } from '../components/Motion';
/**
 * Simplified SHADOW Dashboard (Guest & Authenticated).
 * Maximum 3 summary cards, 1 primary New Analysis button, Recent Reports, AI Assistant access.
 */

import { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useAuthHook } from '../hooks/useAuth';
import { assessmentApi, reportApi, vulnApi, projectReviewApi } from '../api/apiService';

export default function Dashboard() {
  const { user, isAuthenticated, logout } = useAuthHook();
  const navigate = useNavigate();
  const [assessments, setAssessments] = useState([]);
  const [reports, setReports] = useState([]);
  const [projectStats, setProjectStats] = useState(null);
  const [summary, setSummary] = useState(null);
  const [loading, setLoading] = useState(false);
  useEffect(() => {
    let active = true;

    // On cross-account sign-out, clear cached dashboard data so a newly
    // signed-in account never sees the previous user's private reports/assessments.
    const onSignedOut = () => {
      active = false;
      setAssessments([]);
      setReports([]);
      setProjectStats(null);
      setSummary(null);
      setLoading(false);
      navigate('/dashboard', { replace: true });
    };
    window.addEventListener('shadow:signed-out', onSignedOut);

    if (!isAuthenticated) return;
    setLoading(true);
    Promise.all([
      assessmentApi.list().catch(() => []),
      reportApi.list().catch(() => []),
      projectReviewApi.analytics().catch(() => null),
      vulnApi.summary().catch(() => null),
    ])
      .then(([assessList, reportList, reviewStats, vulnSummary]) => {
        if (!active) return;
        setAssessments(Array.isArray(assessList) ? assessList : []);
        setProjectStats(reviewStats);
        setReports(Array.isArray(reportList) ? reportList : []);
        setSummary(vulnSummary);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
      window.removeEventListener('shadow:signed-out', onSignedOut);
    };
  }, [isAuthenticated, navigate, logout]);

  if (!isAuthenticated || !user) {
    return (
      <div className="page">
        <div className="page-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
          <div>
            <h1>Welcome to SHADOW</h1>
            <p className="muted">Upload your security data, get plain-English findings, and download clean reports.</p>
          </div>
          <Link to="/analysis" className="btn-primary">Start Analysis</Link>
        </div>

        <div className="grid-3" style={{ marginBottom: '1.5rem' }}>
          <div className="feature-card">
            <h3>1. Upload your file</h3>
            <p>Drop a sanitized HAR or JSON file, or download a safe example file to try it out.</p>
          </div>
          <div className="feature-card">
            <h3>2. Let SHADOW analyze it</h3>
            <p>SHADOW automatically checks headers, cookies, certificates, and settings offline.</p>
          </div>
          <div className="feature-card">
            <h3>3. Improve your security</h3>
            <p>Review clear recommendations and export your report.</p>
          </div>
        </div>

        <div className="grid-2">
          <div className="card">
            <h2>Sample Report</h2>
            <p className="muted">See how SHADOW explains security findings before creating an account.</p>
            <Link to="/sample-report" className="btn-secondary">View Sample Report</Link>
          </div>
          <div className="card">
            <h2>Need Guidance?</h2>
            <p className="muted">Ask questions in plain English using our AI Assistant.</p>
            <Link to="/ai" className="btn-secondary">Open AI Assistant</Link>
          </div>
        </div>
      </div>
    );
  }

  const totalAnalyses = assessments.length + (projectStats?.total_reviews ?? 0);
  const assessmentIssues =
    summary?.total ??
    assessments.reduce((sum, a) => sum + (a.findings_count || 0), 0);
  const issuesFound = assessmentIssues + (projectStats?.total_findings ?? 0);
  const issuesResolved = summary?.by_status?.resolved ?? 0;
  const recentReports = reports.slice(0, 4);

  return (
    <div className="page">
      <div className="page-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '1rem' }}>
        <div>
          <h1>Welcome back, {user.username}</h1>
          <p className="muted">Here is a quick overview of your security reviews.</p>
        </div>
        <Link to="/analysis" className="btn-primary">New Analysis</Link>
      </div>

      {loading && <p className="muted">Loading your summary...</p>}

      <div className="grid-3" style={{ marginBottom: '1.5rem' }}>
        <div className="card metric">
          <ChartNoAxesColumn aria-hidden="true" size={20}/>
          <div className="muted">Total Analyses</div>
          <div className="status-value"><Counter value={totalAnalyses}/></div>
        </div>
        <div className="card metric">
          <CircleAlert aria-hidden="true" size={20}/>
          <div className="muted">Issues Found</div>
          <div className="status-value"><Counter value={issuesFound}/></div>
        </div>
        <div className="card metric">
          <CircleCheck aria-hidden="true" size={20}/>
          <div className="muted">Issues Resolved</div>
          <div className="status-value"><Counter value={issuesResolved}/></div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <h2>Recent Reports</h2>
          {recentReports.length === 0 ? (
            <div>
              <p className="muted">You haven&apos;t generated any reports yet. Start your first analysis to see results here.</p>
              <Link to="/analysis" className="btn-secondary">Start Your First Analysis</Link>
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.65rem' }}>
              {recentReports.map((r) => (
                <div key={r.id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span>{r.title}</span>
                  <Link to={`/reports/${r.id}`} className="btn-secondary">View</Link>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="card">
          <h2>AI Assistant</h2>
          <p className="muted">Ask questions about your findings or get help deciding what to fix first.</p>
          <Link to="/ai" className="btn-secondary">Ask AI Assistant</Link>
        </div>
      </div>
    </div>
  );
}
