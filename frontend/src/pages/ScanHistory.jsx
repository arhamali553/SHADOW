/**
 * Scan History page.
 * Placeholder for viewing past scan results.
 * No dummy data is displayed.
 */

import { useAuthHook } from '../hooks/useAuth';

export default function ScanHistory() {
  const { user } = useAuthHook();

  return (
    <div className="page">
      <div className="page-header">
        <h1>Scan History</h1>
        <p>Review past security assessments and scan results</p>
      </div>

      <div className="card">
        <h2>Scan Records</h2>
        <div className="empty-state">
          <span className="empty-icon">📜</span>
          <p>No scan history available.</p>
          <p className="empty-detail">
            Scan results will appear here once assessments are run.
            No dummy data is displayed.
          </p>
        </div>
        <p className="user-note">
          Logged in as: <strong>{user?.username || 'User'}</strong> ({user?.role || 'user'})
        </p>
      </div>
    </div>
  );
}
