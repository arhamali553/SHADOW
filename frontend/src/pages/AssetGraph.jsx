/**
 * AssetGraph page.
 * Interactive graph-based visualization of asset relationships using SVG.
 * Nodes represent assets (domains, IPs, certificates, services) and edges
 * represent relationships (resolves_to, has_certificate, runs_service).
 * No external graph libraries used - pure SVG + React.
 */

import { useState, useEffect, useRef } from 'react';
import { useAuthHook } from '../hooks/useAuth';
import { reconApi } from '../api/apiService';

const NODE_COLORS = {
  domain: '#4da6ff',
  ip_address: '#00ff88',
  certificate: '#ff6b6b',
  service: '#ffaa00',
  unknown: '#a0a0a0',
};

export default function AssetGraph() {
  const { user, isAuthenticated } = useAuthHook();
  const [graph, setGraph] = useState({ nodes: [], edges: [] });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const svgRef = useRef(null);

  useEffect(() => {
    loadGraph();
  }, []);

  const loadGraph = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await reconApi.assetGraph();
      setGraph(data);
    } catch (err) {
      setError(err.message || 'Failed to load asset graph');
    } finally {
      setLoading(false);
    }
  };

  // Simple force-directed layout using SVG coordinates
  // Positions are computed deterministically for stability
  useEffect(() => {
    if (!svgRef.current || graph.nodes.length === 0) return;

    const svg = svgRef.current;
    const width = svg.clientWidth || 800;
    const height = svg.clientHeight || 600;
    const centerX = width / 2;
    const centerY = height / 2;

    // Position nodes in a circular layout with clustering by type
    const nodesByType = {};
    graph.nodes.forEach((n) => {
      if (!nodesByType[n.type]) nodesByType[n.type] = [];
      nodesByType[n.type].push(n);
    });

    const types = Object.keys(nodesByType);
    const radius = Math.min(width, height) * 0.35;

    const positionedNodes = {};
    let angleOffset = 0;

    types.forEach((type, typeIdx) => {
      const typeNodes = nodesByType[type];
      const typeRadius = radius * (0.5 + 0.5 * (typeIdx / Math.max(types.length, 1)));

      typeNodes.forEach((node, idx) => {
        const angle = angleOffset + (idx * (2 * Math.PI / Math.max(typeNodes.length, 1)));
        positionedNodes[node.id] = {
          x: centerX + typeRadius * Math.cos(angle),
          y: centerY + typeRadius * Math.sin(angle),
        };
      });

      angleOffset += (2 * Math.PI / Math.max(types.length, 1));
    });

    // Draw edges
    svg.innerHTML = '';

    graph.edges.forEach((edge) => {
      const source = positionedNodes[edge.source];
      const target = positionedNodes[edge.target];
      if (!source || !target) return;

      const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
      line.setAttribute('x1', source.x);
      line.setAttribute('y1', source.y);
      line.setAttribute('x2', target.x);
      line.setAttribute('y2', target.y);
      line.setAttribute('stroke', '#4a4a4a');
      line.setAttribute('stroke-width', '1.5');
      line.setAttribute('opacity', '0.4');
      svg.appendChild(line);

      // Edge label at midpoint
      const midX = (source.x + target.x) / 2;
      const midY = (source.y + target.y) / 2;
      const label = document.createElementNS('http://www.w3.org/2000/svg', 'text');
      label.setAttribute('x', midX);
      label.setAttribute('y', midY - 4);
      label.setAttribute('text-anchor', 'middle');
      label.setAttribute('font-size', '10');
      label.setAttribute('fill', '#707070');
      label.setAttribute('font-family', 'monospace');
      label.textContent = edge.label;
      svg.appendChild(label);
    });

    // Draw nodes
    graph.nodes.forEach((node) => {
      const pos = positionedNodes[node.id];
      if (!pos) return;

      const circle = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
      circle.setAttribute('cx', pos.x);
      circle.setAttribute('cy', pos.y);
      circle.setAttribute('r', '20');
      circle.setAttribute('fill', NODE_COLORS[node.type] || NODE_COLORS.unknown);
      circle.setAttribute('stroke', '#0a0a0a');
      circle.setAttribute('stroke-width', '2');
      circle.setAttribute('cursor', 'pointer');
      circle.setAttribute('data-id', node.id);
      svg.appendChild(circle);

      // Node label
      const label = document.createElementNS('http://www.w3.org/2000/svg', 'text');
      label.setAttribute('x', pos.x);
      label.setAttribute('y', pos.y + 5);
      label.setAttribute('text-anchor', 'middle');
      label.setAttribute('font-size', '11');
      label.setAttribute('fill', '#0a0a0a');
      label.setAttribute('font-weight', '600');
      label.setAttribute('font-family', 'sans-serif');
      label.textContent = node.label.length > 12 ? node.label.slice(0, 12) + '…' : node.label;
      svg.appendChild(label);
    });
  }, [graph]);

  if (!isAuthenticated || !user) return null;

  if (loading) {
    return (
      <div className="page">
        <div className="page-header"><h1>Loading Asset Graph…</h1></div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="page">
        <div className="page-header"><h1>Asset Graph</h1></div>
        <div className="card">
          <p>{error}</p>
          <button className="btn btn-primary" onClick={loadGraph}>
            Retry
          </button>
        </div>
      </div>
    );
  }

  const nodeCounts = graph.nodes.reduce((acc, n) => {
    acc[n.type] = (acc[n.type] || 0) + 1;
    return acc;
  }, {});

  return (
    <div className="page">
      <div className="page-header">
        <h1>Asset Relationship Graph</h1>
        <p>
          Visual representation of assets and their relationships. Nodes are
          clustered by type; edges show how assets are connected.
        </p>
      </div>

      {error && <div className="error-message">{error}</div>}

      <div className="card graph-card">
        <h2>Network Graph ({graph.nodes.length} assets, {graph.edges.length} relationships)</h2>
        <div className="graph-legend" style={{ marginBottom: '1rem', display: 'flex', gap: '1.5rem', flexWrap: 'wrap' }}>
          {['domain', 'ip_address', 'certificate', 'service'].map((type) => (
            <span key={type} className="legend-item" style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
              <span className="legend-dot" style={{ backgroundColor: NODE_COLORS[type] }} />
              {type.charAt(0).toUpperCase() + type.slice(1).replace('_', ' ')} ({nodeCounts[type] || 0})
            </span>
          ))}
        </div>
        <div className="graph-container" style={{ position: 'relative', width: '100%', height: '500px', backgroundColor: '#121212', borderRadius: '8px', border: '1px solid #2a2a2a' }}>
          <svg
            ref={svgRef}
            width="100%"
            height="100%"
            style={{ borderRadius: '8px' }}
          />
        </div>
        {graph.nodes.length === 0 && (
          <div className="empty-state" style={{ padding: '3rem' }}>
            <span className="empty-icon">🎯</span>
            <p>No assets in the graph yet.</p>
            <p className="empty-detail">
              Run a reconnaissance scan to discover assets and their relationships.
            </p>
          </div>
        )}
      </div>
    </div>
  );
}
