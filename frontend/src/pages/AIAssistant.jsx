/**
 * Simplified AI Assistant Page.
 * Clean chat interface with plain-English suggested questions.
 * Hides provider configuration, API keys, and token statistics from ordinary users.
 */

import { useEffect, useState } from 'react';
import { aiApi } from '../api/apiService';

const SUGGESTED = [
  'What do my results mean?',
  'Which issue should I fix first?',
  'How can I improve my security?',
  'Explain my report in simple words.',
];

export default function AIAssistant() {
  const [available, setAvailable] = useState(true);
  const [messages, setMessages] = useState([]);
  const [input, setInput] = useState('');
  const [sending, setSending] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    aiApi
      .connection()
      .then((res) => setAvailable(Boolean(res?.available ?? res?.connected)))
      .catch(() => setAvailable(false));
  }, []);

  const sendMessage = async (text) => {
    const trimmed = String(text || '').trim();
    if (!trimmed) return;
    setError('');
    setMessages((prev) => [...prev, { role: 'user', content: trimmed }]);
    setInput('');
    setSending(true);
    try {
      const res = await aiApi.chat(trimmed, undefined, undefined, true, true);
      setMessages((prev) => [
        ...prev,
        { role: 'assistant', content: res?.response || res?.message || 'No response received.' },
      ]);
    } catch (err) {
      setError(err.message || 'AI Assistant is currently unavailable.');
    } finally {
      setSending(false);
    }
  };

  return (
    <div className="page">
      <div className="page-header">
        <h1>AI Assistant</h1>
        <p className="muted">Ask questions about your security findings in everyday language.</p>
      </div>

      {!available && (
        <div className="alert alert-info" style={{ marginBottom: '1rem' }}>
          AI Assistant is not configured right now. You can still run analyses and download reports normally.
        </div>
      )}

      {error && <div className="alert alert-error">{error}</div>}

      <div className="card" style={{ marginBottom: '1rem' }}>
        <div className="muted" style={{ marginBottom: '0.6rem' }}>Suggested questions:</div>
        <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
          {SUGGESTED.map((q) => (
            <button
              key={q}
              type="button"
              className="btn-secondary"
              disabled={sending}
              onClick={() => sendMessage(q)}
            >
              {q}
            </button>
          ))}
        </div>
      </div>

      <div className="card">
        <div style={{ minHeight: '220px', maxHeight: '420px', overflowY: 'auto', marginBottom: '1rem', display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
          {messages.length === 0 ? (
            <p className="muted">Choose a suggested question above or type your own below.</p>
          ) : (
            messages.map((m, idx) => (
              <div
                key={idx}
                className="feature-card"
                style={{
                  alignSelf: m.role === 'user' ? 'flex-end' : 'flex-start',
                  maxWidth: '85%',
                }}
              >
                <div className="muted" style={{ fontSize: '0.75rem', marginBottom: '0.25rem' }}>
                  {m.role === 'user' ? 'You' : 'SHADOW Assistant'}
                </div>
                <div style={{ whiteSpace: 'pre-wrap' }}>{m.content}</div>
              </div>
            ))
          )}
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            sendMessage(input);
          }}
          style={{ display: 'flex', gap: '0.65rem' }}
        >
          <input
            type="text"
            placeholder="Ask a question about your results..."
            value={input}
            onChange={(e) => setInput(e.target.value)}
            style={{ flex: 1 }}
          />
          <button type="submit" className="btn-primary" disabled={sending || !input.trim()}>
            {sending ? 'Thinking...' : 'Send'}
          </button>
        </form>
      </div>
    </div>
  );
}
