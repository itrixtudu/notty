import Link from 'next/link';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import styles from '../styles/Audit.module.css';

const API_ROOT = '/api/audit/v1';

async function jsonRequest(path) {
  const response = await fetch(path, { cache: 'no-store' });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(body?.error?.message || body?.message || `Request failed (${response.status})`);
  }
  return body;
}

function eventList(body) {
  if (Array.isArray(body)) return body;
  return Array.isArray(body?.events) ? body.events : [];
}

function sessionList(body) {
  if (Array.isArray(body)) return body;
  return Array.isArray(body?.sessions) ? body.sessions : [];
}

function eventKey(event, index) {
  return String(event?.eventId || event?.id || event?.sequence || `event-${index}`);
}

function eventTime(event) {
  return event?.receivedAt || event?.observedAt || event?.timestamp || event?.ts || '';
}

function eventType(event) {
  return event?.eventType || event?.type || 'event';
}

function safeEventText(event) {
  try {
    return JSON.stringify(event, null, 2);
  } catch {
    return '[unrenderable event]';
  }
}

export default function AuditPage() {
  const [status, setStatus] = useState(null);
  const [sessions, setSessions] = useState([]);
  const [events, setEvents] = useState([]);
  const [verification, setVerification] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const [live, setLive] = useState(true);
  const [filters, setFilters] = useState({ sessionId: '', source: '', eventType: '' });
  const refreshing = useRef(false);

  const coverage = useMemo(() => {
    const sources = new Set(events.map((event) => event?.source).filter(Boolean));
    const gaps = events.filter((event) => {
      const type = String(eventType(event));
      return type.includes('discontinuity')
        || type.endsWith('.incomplete')
        || type.endsWith('.gap');
    }).length;
    return { sources: sources.size, gaps };
  }, [events]);

  const queryString = useMemo(() => {
    const query = new URLSearchParams({ limit: '200' });
    for (const [key, value] of Object.entries(filters)) {
      if (value.trim()) query.set(key, value.trim());
    }
    return query.toString();
  }, [filters]);

  const refresh = useCallback(async () => {
    refreshing.current = true;
    setLoading(true);
    setError('');
    try {
      // Keep whole-ledger queries serialized so this page does not consume
      // the broker's bounded query slots with its own parallel refresh.
      const nextStatus = await jsonRequest(`${API_ROOT}/status`);
      const nextSessions = await jsonRequest(`${API_ROOT}/sessions`);
      const nextEvents = await jsonRequest(`${API_ROOT}/events?${queryString}`);
      setStatus(nextStatus);
      setSessions(sessionList(nextSessions));
      setEvents(eventList(nextEvents));
    } catch (requestError) {
      setError(requestError.message || 'Unable to load the audit ledger');
    } finally {
      refreshing.current = false;
      setLoading(false);
    }
  }, [queryString]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    if (!live || loading || refreshing.current) return undefined;
    const stream = new EventSource(`${API_ROOT}/events/stream?${queryString}`);
    const receive = (message) => {
      try {
        const event = JSON.parse(message.data);
        setEvents((current) => {
          const key = eventKey(event, current.length);
          if (current.some((entry, index) => eventKey(entry, index) === key)) return current;
          return [...current, event].slice(-500);
        });
      } catch {
        setError('The audit stream returned an invalid event');
      }
    };
    stream.addEventListener('audit.event', receive);
    stream.addEventListener('audit.error', (message) => {
      try {
        const body = JSON.parse(message.data);
        setError(body?.error?.message || 'Audit stream unavailable');
      } catch {
        setError('Audit stream unavailable');
      }
    });
    stream.onerror = () => setError('Audit stream interrupted; reconnecting');
    return () => stream.close();
  }, [live, loading, queryString]);

  const verify = async () => {
    setError('');
    try {
      setVerification(await jsonRequest(`${API_ROOT}/verify?full=true`));
    } catch (requestError) {
      setError(requestError.message || 'Verification failed');
    }
  };

  return (
    <main className={styles.page}>
      <header className={styles.header}>
        <div>
          <div className={styles.titleLine}>
            <h1>Audit ledger</h1>
            <span className={status?.healthy === false ? styles.badgeError : styles.badge}>
              {status?.healthy === false ? 'attention' : status ? 'connected' : 'offline'}
            </span>
          </div>
          <p>Tamper-evident ledger records for this project’s conversation, Collab, terminal, tool, and observed network activity.</p>
        </div>
        <nav className={styles.nav} aria-label="Primary">
          <Link href="/">Terminals</Link>
          <Link href="/collab">Collab</Link>
          <Link href="/audit" aria-current="page">Audit</Link>
        </nav>
      </header>

      {error && <div className={styles.error} role="alert">{error}</div>}

      <section className={styles.statusGrid} aria-label="Audit status">
        <div><span>Run</span><strong>{status?.runId || status?.run?.id || 'Unavailable'}</strong></div>
        <div><span>Last sequence</span><strong>{String(status?.lastSequence ?? status?.sequence ?? '—')}</strong></div>
        <div><span>Signed checkpoints</span><strong>{String(status?.checkpointCount ?? '—')}</strong></div>
        <div><span>Signing key</span><strong>{status?.keyId || '—'}</strong></div>
        <div><span>Ledger events</span><strong>{String(status?.eventCount ?? events.length)}</strong></div>
        <div>
          <span>Large payloads</span>
          <strong>{status?.payloadChunks
            ? `${status.payloadChunks.complete ? 'complete' : 'incomplete'} · ${status.payloadChunks.pendingGroupCount} pending`
            : '—'}</strong>
        </div>
        <div><span>Visible coverage</span><strong>{coverage.sources} sources · {coverage.gaps} gaps</strong></div>
      </section>

      <section className={styles.controls} aria-label="Audit filters and actions">
        <label>
          Session
          <select
            value={filters.sessionId}
            onChange={(event) => setFilters((current) => ({ ...current, sessionId: event.target.value }))}
          >
            <option value="">All sessions</option>
            {sessions.filter((session) => session?.sessionId || session?.id).map((session, index) => {
              const value = String(session.sessionId || session.id);
              return <option key={`${value}-${index}`} value={value}>{value}</option>;
            })}
          </select>
        </label>
        <label>
          Source
          <input
            value={filters.source}
            onChange={(event) => setFilters((current) => ({ ...current, source: event.target.value }))}
            placeholder="notty.collab"
          />
        </label>
        <label>
          Event type
          <input
            value={filters.eventType}
            onChange={(event) => setFilters((current) => ({ ...current, eventType: event.target.value }))}
            placeholder="tool.request"
          />
        </label>
        <div className={styles.actions}>
          <button type="button" onClick={() => setLive((value) => !value)}>{live ? 'Pause live' : 'Resume live'}</button>
          <button type="button" onClick={refresh} disabled={loading}>{loading ? 'Loading…' : 'Refresh'}</button>
          <button type="button" onClick={verify}>Verify full ledger</button>
          <a href={`${API_ROOT}/export`} download>Export verification bundle</a>
        </div>
      </section>

      {verification && (
        <section className={styles.verification} aria-live="polite">
          <strong>Verification result</strong>
          <pre>{safeEventText(verification)}</pre>
        </section>
      )}

      <section className={styles.events} aria-label="Audit events">
        {events.length === 0 ? (
          <div className={styles.empty}>{loading ? 'Loading audit events…' : 'No matching audit events.'}</div>
        ) : events.map((event, index) => (
          <article className={styles.event} key={eventKey(event, index)}>
            <div className={styles.eventHeader}>
              <strong>{eventType(event)}</strong>
              <span>{event?.source || 'unknown source'}</span>
              <time>{eventTime(event)}</time>
              <code>#{String(event?.sequence ?? '—')}</code>
            </div>
            <pre>{safeEventText(event)}</pre>
          </article>
        ))}
      </section>
    </main>
  );
}
