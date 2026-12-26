/**
 * AssetInventory page.
 * Displays the asset inventory with tables for domains, IP addresses,
 * certificates, and services. Integrates with GET /recon/assets and
 * GET /recon/assets/:type endpoints.
 */

import { useState, useEffect } from 'react';
import { useAuthHook } from '../hooks/useAuth';
import { reconApi } from '../api/apiService';

const ASSET_TYPE_LABELS = {
  domain: 'Domain',
  ip_address: 'IP Address',
  certificate: 'Certificate',
  service: 'Service',
};

const ASSET_TYPE_COLORS = {
  domain: '#4da6ff',
  ip_address: '#00ff88',
  certificate: '#ff6b6b',
  service: '#ffaa00',
};

export default function AssetInventory() {
  const { user, isAuthenticated } = useAuthHook();
  const [assets, setAssets] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [filterType, setFilterType] = useState('all');

  useEffect(() => {
    loadAssets();
  }, [filterType]);

  const loadAssets = async () => {
    setLoading(true);
    setError(null);
    try {
      if (filterType === 'all') {
        const data = await reconApi.assets();
        setAssets(data);
      } else {
        const data = await reconApi.assetsByType(filterType);
        setAssets(data);
      }
    } catch (err) {
      setError(err.message || 'Failed to load assets');
    } finally {
      setLoading(false);
    }
  };

  const typeCounts = assets.reduce((acc, a) => {
    acc[a.asset_type] = (acc[a.asset_type] || 0) + 1;
    return acc;
  }, {});

  if (!isAuthenticated || !user) return null;

  return (
    <div className="page">
      <div className="page-header">
        <h1>Asset Inventory</h1>
        <p>Authorized domains, addresses, certificates, and services discovered through reconnaissance.</p>
      </div>

      {error && <div className="error-message">{error}</div>}

      {/* Asset Type Filter */}
      <div className="card filter-card">
        <h2>Filter by Asset Type</h2>
        <div className="type-filter" style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap' }}>
          <button
            className={`filter-btn ${filterType === 'all' ? 'active' : ''}`}
            onClick={() => setFilterType('all')}
          >
            All ({assets.length})
          </button>
          {['domain', 'ip_address', 'certificate', 'service'].map((type) => (
            <button
              key={type}
              className={`filter-btn ${filterType === type ? 'active' : ''}`}
              onClick={() => setFilterType(type)}
              style={{
                color: ASSET_TYPE_COLORS[type],
                borderColor: `${ASSET_TYPE_COLORS[type]}44`,
              }}
            >
              {ASSET_TYPE_LABELS[type]} ({typeCounts[type] || 0})
            </button>
          ))}
        </div>
      </div>

      {/* Asset Tables by Type */}
      {['domain', 'ip_address', 'certificate', 'service'].map((type) => {
        const typeAssets = assets.filter((a) => a.asset_type === type);
        if (filterType !== 'all' && filterType !== type) return null;
        return (
          <div className="card" key={type}>
            <h2>
              {ASSET_TYPE_LABELS[type]} ({typeAssets.length})
              <span
                className="type-badge"
                style={{ color: ASSET_TYPE_COLORS[type], float: 'right' }}
              >
                {type}
              </span>
            </h2>
            {typeAssets.length === 0 ? (
              <div className="empty-state" style={{ padding: '1.5rem' }}>
                <p>No {ASSET_TYPE_LABELS[type].toLowerCase()} assets found.</p>
              </div>
            ) : (
              <table className="targets-table">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Description</th>
                    <th>Created</th>
                  </tr>
                </thead>
                <tbody>
                  {typeAssets.map((a) => (
                    <tr key={a.id}>
                      <td>
                        <span className="asset-name">{a.name}</span>
                      </td>
                      <td style={{ maxWidth: '300px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {a.description || '—'}
                      </td>
                      <td>
                        {a.created_at ? new Date(a.created_at).toLocaleString() : '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        );
      })}

      {assets.length === 0 && !error && (
        <div className="empty-state">
          <span className="empty-icon">🎯</span>
          <p>No assets in inventory yet.</p>
          <p className="empty-detail">
            Run a reconnaissance scan to discover and inventory assets.
          </p>
        </div>
      )}
    </div>
  );
}
