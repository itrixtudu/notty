import { useEffect, useRef, useState } from 'react';
import { runningJob } from '../../modules/setup/client';
import styles from './Setup.module.css';

const scripts = new Map();
function loadScript(source) {
  if (!scripts.has(source)) {
    scripts.set(source, new Promise((resolve, reject) => {
      const script = document.createElement('script');
      script.src = source;
      script.onload = resolve;
      script.onerror = () => reject(new Error('Terminal assets are unavailable. Provide the complete setup image.'));
      document.head.appendChild(script);
    }));
  }
  return scripts.get(source);
}

export default function SetupTerminal({ job, onError }) {
  const container = useRef(null);
  const terminal = useRef(null);
  const currentJob = useRef(job);
  const connection = useRef(null);
  const [ready, setReady] = useState(false);
  const [error, setError] = useState('');
  const [connected, setConnected] = useState(false);
  currentJob.current = job;

  useEffect(() => {
    let disposed = false;
    let observer;
    let input;
    let resizeTimer;
    const css = document.createElement('link');
    css.rel = 'stylesheet';
    css.href = '/vendor/xterm.css';
    document.head.appendChild(css);
    Promise.all([loadScript('/vendor/xterm.js'), loadScript('/vendor/xterm-fit.js')])
      .then(() => {
        if (disposed) return;
        const instance = new window.Terminal({
          fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
          fontSize: 13, cursorBlink: true, scrollback: 5000,
          theme: { background: '#0a0f16', foreground: '#d5e1ec', cursor: '#85e3ba' },
        });
        const fit = new window.FitAddon.FitAddon();
        instance.loadAddon(fit);
        instance.open(container.current);
        terminal.current = instance;
        input = instance.onData(data => {
          const active = currentJob.current;
          if (active && runningJob(active) && connection.current?.readyState === WebSocket.OPEN) {
            connection.current.send(JSON.stringify({ type: 'input', data }));
          }
        });
        const resize = () => {
          clearTimeout(resizeTimer);
          resizeTimer = setTimeout(() => {
            if (disposed) return;
            fit.fit();
            const active = currentJob.current;
            if (active && runningJob(active) && connection.current?.readyState === WebSocket.OPEN) {
              connection.current.send(JSON.stringify({ type: 'resize', cols: instance.cols, rows: instance.rows }));
            }
          }, 100);
        };
        observer = new ResizeObserver(resize);
        observer.observe(container.current);
        resize();
        setReady(true);
      }).catch(failure => { if (!disposed) setError(failure.message); });
    return () => {
      disposed = true;
      clearTimeout(resizeTimer);
      observer?.disconnect();
      input?.dispose();
      terminal.current?.dispose();
      terminal.current = null;
      css.remove();
    };
  }, [onError]);

  useEffect(() => {
    if (!ready || !terminal.current || !job) return undefined;
    let stopped = false;
    let retry;
    let socket;
    const connect = () => {
      let cursor = 0;
      socket = new WebSocket(`ws://${window.location.host}/api/setup/jobs/${encodeURIComponent(job.id)}/terminal`);
      connection.current = socket;
      socket.onopen = () => {
        terminal.current?.reset();
        setConnected(true);
        setError('');
        const instance = terminal.current;
        if (instance && runningJob(currentJob.current)) socket.send(JSON.stringify({ type: 'resize', cols: instance.cols, rows: instance.rows }));
      };
      socket.onmessage = event => {
        try {
          const message = JSON.parse(event.data);
          if (message.type === 'output') {
            if (message.outputStart > cursor) terminal.current?.write('\r\n[Earlier output is outside the retained history.]\r\n');
            if (message.output) terminal.current?.write(message.output);
            cursor = message.cursor ?? cursor;
          }
          if (message.type === 'error') setError(message.error || message.message || 'Terminal request failed.');
        } catch { setError('The terminal returned an invalid message.'); }
      };
      socket.onclose = () => {
        if (stopped) return;
        setConnected(false);
        if (runningJob(currentJob.current)) retry = setTimeout(connect, 1500);
      };
      socket.onerror = () => { if (!stopped) setError('Terminal connection interrupted. Reconnecting to the running action…'); };
    };
    connect();
    return () => { stopped = true; clearTimeout(retry); socket?.close(); connection.current = null; };
  }, [job?.id, ready]);

  return <div>
    {error && <p className={styles.error} role="alert">{error}</p>}
    {job && runningJob(job) && <small className={styles.muted}>{connected ? 'Terminal connected · input is sent to this action' : 'Connecting to terminal…'}</small>}
    <div ref={container} className={styles.terminal} aria-label="Interactive environment terminal" />
    {error && <pre className={styles.log}>{job?.output}</pre>}
  </div>;
}
