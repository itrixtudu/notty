import Head from 'next/head';
import Link from 'next/link';
import { createContext, useCallback, useContext, useEffect, useId, useRef, useState } from 'react';
import { clone, runningJob, setupRequest } from '../../modules/setup/client';
import { actionLabel, enforcementLabel, environmentAvailability, hostAccessUnavailable, phaseNames, profileRequestOptions, profileUnavailable, setNetworkEnforcement } from '../../modules/setup/environment';
import SetupTerminal from './SetupTerminal';
import ImagePicker from './ImagePicker';
import ImageGraph from './ImageGraph';
import { assignImage, imageReference } from '../../modules/setup/imageGraph';
import styles from './Setup.module.css';

const sections = [
  ['project', 'Project'], ['images', 'Images & features'], ['network', 'Network policy'],
  ['tools', 'Agent activity & files'], ['ci', 'CI & transfers'], ['settings', 'Settings'], ['activity', 'Activity'],
];
const titles = { ...Object.fromEntries(sections), tools: 'Agent activity & filesystem policy' };
const phases = ['dev', 'build', 'run'];
const evidenceKinds = [['net', 'Network activity'], ['exec', 'Executable inventory'], ['tools', 'Agent history']];
const mountPresets = [
  ['arduino-packages', 'Arduino packages'], ['arduino-sketchbook', 'Arduino sketchbook'],
  ['node-modules', 'Node modules'], ['zig', 'Zig tools'], ['durdraw', 'durdraw settings'], ['notty-settings', 'Notty settings'],
];
const descriptions = {
  project: 'Configure your environments, then compose, run, and profile from one workspace.',
  images: 'Choose an image and its features (services and tools), then configure how this environment runs.',
  network: 'Capture traffic, inspect exact evidence, and explicitly activate reviewed decisions.',
  tools: 'Review recorded agent calls and configure filesystem access for future DEV containers.',
  ci: 'Transfer environment configuration and policies, or run a saved BUILD configuration locally.',
  settings: 'Personal commands, aliases, signing, and host readiness.',
  activity: 'Follow action output and reconnect to interactive environments.',
};
const ValidationContext = createContext('');

function Field({ label, hint, children, field, inputId }) {
  const error = useContext(ValidationContext);
  const fieldError = field && error.includes(field) ? error : '';
  if (inputId) return <div className={styles.field} data-setup-field={field}><label htmlFor={inputId}>{label}</label>{children}{hint && <small>{hint}</small>}{fieldError && <small role="alert" style={{ color: '#ffc2b8' }}>{fieldError}</small>}</div>;
  return <label className={styles.field} data-setup-field={field}><span>{label}</span>{children}{hint && <small>{hint}</small>}{fieldError && <small role="alert" style={{ color: '#ffc2b8' }}>{fieldError}</small>}</label>;
}

function Check({ label, ariaLabel, checked, onChange, disabled }) {
  return <label className={styles.check}><input type="checkbox" aria-label={ariaLabel} checked={Boolean(checked)} disabled={disabled} onChange={event => onChange(event.target.checked)} /><span>{label}</span></label>;
}

function ControlHint({ reason, label, children }) {
  const id = useId();
  const [open, setOpen] = useState(false);
  if (!reason) return children;
  return <span className={styles.controlHint} tabIndex={0} role="group" aria-label={label} aria-describedby={id}
    onMouseEnter={() => setOpen(true)} onMouseLeave={() => setOpen(false)}
    onFocus={() => setOpen(true)} onBlur={() => setOpen(false)}
    onKeyDown={event => { if (event.key === 'Escape') setOpen(false); }}>
    {children}<span id={id} role="tooltip" className={styles.tooltip} hidden={!open}>{reason}</span>
  </span>;
}

function ActionButton({ reason, disabled, children, ...props }) {
  return <ControlHint reason={reason} label={typeof children === 'string' ? children : undefined}>
    <button {...props} disabled={disabled || Boolean(reason)}>{children}</button>
  </ControlHint>;
}

function JsonField({ label, value, onChange, fieldKey, drafts, setDrafts, issues, setIssues, hint, rows = 5 }) {
  const raw = drafts[fieldKey];
  let text = JSON.stringify(value, null, 2);
  if (raw !== undefined) {
    try { if (JSON.stringify(JSON.parse(raw)) === JSON.stringify(value)) text = raw; }
    catch { text = raw; }
  }
  const change = event => {
    const updated = event.target.value;
    setDrafts(current => ({ ...current, [fieldKey]: updated }));
    try {
      const parsed = JSON.parse(updated);
      if (Array.isArray(value) && !Array.isArray(parsed)) throw new Error('Expected a JSON array.');
      if (value && typeof value === 'object' && !Array.isArray(value) && (!parsed || typeof parsed !== 'object' || Array.isArray(parsed))) throw new Error('Expected a JSON object.');
      onChange(parsed);
      setIssues(current => { const next = { ...current }; delete next[fieldKey]; return next; });
    } catch (error) {
      setIssues(current => ({ ...current, [fieldKey]: `${label}: ${error.message}` }));
    }
  };
  return <Field label={label} hint={hint} field={/^(dev|build|run)\./.test(fieldKey) ? `workloads.${fieldKey}` : fieldKey}>
    <textarea value={text} rows={rows} onChange={change} spellCheck={false} aria-invalid={Boolean(issues[fieldKey])} />
    {issues[fieldKey] && <small role="alert">{issues[fieldKey]}</small>}
  </Field>;
}

function SchemaFields({ schema, value, onChange, prefix, jsonProps }) {
  return Object.entries(schema.properties || {}).map(([key, field]) => {
    const label = key.replace(/([A-Z])/g, ' $1').replace(/^./, first => first.toUpperCase());
    const update = updated => onChange({ ...value, [key]: updated });
    if (field.type === 'object') return <details key={key} className={styles.details}><summary>{label}</summary><SchemaFields schema={field} value={value[key] || {}} onChange={update} prefix={`${prefix}.${key}`} jsonProps={jsonProps} /></details>;
    if (field.type === 'array') return <JsonField key={key} {...jsonProps} fieldKey={`${prefix}.${key}`} label={label} value={value[key] || []} onChange={update} rows={3} />;
    if (field.type === 'boolean') return <Check key={key} label={label} checked={value[key]} onChange={update} />;
    return <Field key={key} label={label}>{field.enum
      ? <select value={value[key]} onChange={event => update(event.target.value)}>{field.enum.map(item => <option key={String(item)} value={item}>{String(item)}</option>)}</select>
      : <input type={field.type === 'integer' ? 'number' : 'text'} value={value[key] ?? ''} min={field.minimum} max={field.maximum} maxLength={field.maxLength} onChange={event => update(field.type === 'integer' ? Number(event.target.value) : event.target.value)} />}</Field>;
  });
}

function ReviewLinks({ reviews, kind }) {
  const matching = (reviews || []).filter(review => !kind || review.kind === kind || review.type === kind || (kind === 'net' && review.kind === 'network'));
  return matching.length ? <div className={styles.tableWrap}><table className={styles.table}>
    <thead><tr><th>Review</th><th>Environment</th><th>Status</th><th /></tr></thead>
    <tbody>{matching.map(review => <tr key={review.id}>
      <td>{review.name || review.revision || review.id}</td><td>{(review.phase || '').toUpperCase()}</td><td>{review.status || 'Ready for review'}</td>
      <td><Link href={`${kind === 'tools' ? '/tool-review' : '/policy-review'}?session=${encodeURIComponent(review.id)}`}>{kind === 'tools' ? 'Review agent activity' : 'Open network review'} →</Link></td>
    </tr>)}</tbody>
  </table></div> : <p className={styles.empty}>No {kind === 'tools' ? 'agent activity' : 'network'} reviews are open yet.</p>;
}

export default function SetupPage() {
  const [snapshot, setSnapshot] = useState(null);
  const [document, setDocument] = useState(null);
  const [catalog, setCatalog] = useState({});
  const [preferences, setPreferences] = useState(null);
  const [savedPreferences, setSavedPreferences] = useState(null);
  const [hostSettings, setHostSettings] = useState(null);
  const [hostSnapshot, setHostSnapshot] = useState(null);
  const [hostSchema, setHostSchema] = useState(null);
  const [hostActions, setHostActions] = useState([]);
  const [mcp, setMcp] = useState({ name: 'NOSH-DEV-MCP-NET', revision: '', collab: false, notty: false, destination: '127.0.0.1', topology: 'same-container', direction: 'egress' });
  const [section, setSection] = useState('project');
  const [phase, setPhase] = useState('dev');
  const [jobs, setJobs] = useState([]);
  const [captures, setCaptures] = useState([]);
  const [captureReport, setCaptureReport] = useState(null);
  const [captureErrors, setCaptureErrors] = useState([]);
  const [selectedJob, setSelectedJob] = useState(null);
  const [jobDetail, setJobDetail] = useState(null);
  const [busy, setBusy] = useState(false);
  const [metadataLoading, setMetadataLoading] = useState(false);
  const [error, setError] = useState('');
  const [conflict, setConflict] = useState(false);
  const [notice, setNotice] = useState('');
  const [drafts, setDrafts] = useState({});
  const [issues, setIssues] = useState({});
  const [options, setOptions] = useState({
    duration: '', kind: 'net', learnedRevision: '', review: '', decisionDigest: '',
    transferPath: '.nosh/settings-export.json', importPath: '', ciProfile: '', ciOutput: 'nosh-ci-output',
    policyName: '', policyRevision: '', policyKind: 'dev-runtime', include: '',
    toolReview: '', policyDigest: '', transferCategory: 'ci',
  });
  const mounted = useRef(true);
  const initialization = useRef(null);
  const profileKindInput = useRef(null);
  const observedJobs = useRef(new Map());
  const reportError = useCallback(failure => {
    const message = failure?.message || String(failure);
    setError(message);
    if (failure?.status === 409) setConflict(true);
    const match = message.match(/(workloads\.(dev|build|run)\.[A-Za-z.]+)/);
    if (match) {
      setPhase(match[2]);
      setSection(match[1].includes('policyInputs') ? 'network' : 'images');
      setTimeout(() => window.document.querySelector(`[data-setup-field="${match[1]}"] input, [data-setup-field="${match[1]}"] select, [data-setup-field="${match[1]}"] textarea`)?.focus(), 0);
    }
  }, []);
  const dirty = snapshot && JSON.stringify(document) !== JSON.stringify(snapshot.document);
  const activeJob = jobs.find(runningJob);
  const workload = document?.workloads?.[phase];
  const inspection = workload?.runtimeHttpInspection || { provider: 'none', failureMode: 'best-effort', rules: [], archive: false };
  const editingLocked = busy || Boolean(activeJob);
  const jsonProps = { drafts, setDrafts, issues, setIssues };

  const load = useCallback(async () => {
    setError('');
    const state = await setupRequest('/state');
    if (!mounted.current) return;
    setSnapshot(state);
    setDocument(clone(state.document));
    setJobs(state.jobs || []);
    observedJobs.current = new Map((state.jobs || []).map(job => [job.id, job.status]));
    setDrafts({});
    setIssues({});
    setConflict(false);
    const [catalogResult, preferenceResult, hostResult] = await Promise.allSettled([
      setupRequest('/catalog'), setupRequest('/preferences'), setupRequest('/host'),
    ]);
    if (!mounted.current) return;
    if (catalogResult.status === 'fulfilled') setCatalog(catalogResult.value);
    if (preferenceResult.status === 'fulfilled') {
      setPreferences(preferenceResult.value);
      setSavedPreferences(clone(preferenceResult.value));
    }
    if (hostResult.status === 'fulfilled') {
      setHostSnapshot(hostResult.value.document);
      setHostSettings(clone(hostResult.value.document.profile));
      setHostSchema(hostResult.value.schema);
      setHostActions(hostResult.value.actions || []);
    }
    if (catalogResult.status === 'rejected') reportError(catalogResult.reason);
    if (preferenceResult.status === 'rejected') reportError(preferenceResult.reason);
    if (hostResult.status === 'rejected') reportError(hostResult.reason);
  }, [reportError]);

  useEffect(() => {
    mounted.current = true;
    const initialize = async () => {
      const fragment = window.location.hash.slice(1);
      const fragmentParams = new URLSearchParams(fragment);
      const token = fragmentParams.get('token') || (/^[A-Za-z0-9_-]{32,}$/.test(fragment) ? fragment : '');
      if (fragment) window.history.replaceState(null, '', window.location.pathname + window.location.search);
      if (token) await setupRequest('/session', { method: 'POST', body: { token } });
      const review = fragmentParams.get('review');
      if (review && /^[a-f0-9]{64}$/.test(review)) {
        window.location.replace(`${fragmentParams.get('type') === 'tools' ? '/tool-review' : '/policy-review'}?session=${review}`);
        return;
      }
      await load();
    };
    if (!initialization.current) initialization.current = initialize();
    initialization.current.catch(reportError);
    return () => { mounted.current = false; };
  }, [load, reportError]);

  useEffect(() => {
    if (!snapshot) return undefined;
    let stopped = false;
    let timer;
    const poll = async () => {
      try {
        const result = await setupRequest('/jobs');
        if (stopped) return;
        for (const job of result.jobs || []) {
          if (runningJob({ status: observedJobs.current.get(job.id) }) && !runningJob(job)) {
            setNotice(`${actionLabel(job.action, job.phase)} ${job.status}. Reload saved settings after actions that change project settings or network rule references.`);
          }
        }
        observedJobs.current = new Map((result.jobs || []).map(job => [job.id, job.status]));
        setJobs(result.jobs || []);
        const selected = selectedJob || (result.jobs || []).find(runningJob)?.id || result.jobs?.at(-1)?.id;
        if (selected) {
          const detail = await setupRequest(`/jobs/${encodeURIComponent(selected)}`);
          if (!stopped) setJobDetail(detail.job || detail);
        }
        const reviews = await setupRequest('/reviews');
        if (!stopped) setSnapshot(current => ({ ...current, reviews: reviews.reviews || [] }));
      } catch (failure) { if (!stopped) reportError(failure); }
      finally { if (!stopped) timer = setTimeout(poll, 700); }
    };
    poll();
    return () => { stopped = true; clearTimeout(timer); };
  }, [Boolean(snapshot), selectedJob, reportError]);

  useEffect(() => {
    const leave = event => {
      if (dirty || Object.keys(issues).length || (preferences && JSON.stringify(preferences) !== JSON.stringify(savedPreferences)) || (hostSettings && JSON.stringify(hostSettings) !== JSON.stringify(hostSnapshot?.profile))) {
        event.preventDefault();
        event.returnValue = '';
      }
    };
    window.addEventListener('beforeunload', leave);
    return () => window.removeEventListener('beforeunload', leave);
  }, [dirty, issues, preferences, savedPreferences, hostSettings, hostSnapshot]);

  useEffect(() => {
    if (workload?.image?.source !== 'dockerfile' || !workload.image.dockerfile) {
      setMetadataLoading(false);
      return undefined;
    }
    const filename = workload.image.dockerfile;
    let current = true;
    setMetadataLoading(true);
    const timer = setTimeout(async () => {
      try {
        const metadata = await setupRequest(`/image-metadata?file=${encodeURIComponent(filename)}`);
        if (!current) return;
        setDocument(value => ({ ...value, workloads: { ...value.workloads, [phase]: { ...value.workloads[phase], image: { ...value.workloads[phase].image, features: metadata.features } } } }));
        setSnapshot(value => ({ ...value, featureSnapshots: { ...value.featureSnapshots, [filename]: metadata.snapshot } }));
      } catch (failure) { if (current) reportError(failure); }
      finally { if (current) setMetadataLoading(false); }
    }, 350);
    return () => { current = false; clearTimeout(timer); };
  }, [phase, workload?.image?.source, workload?.image?.dockerfile, reportError]);

  const updateWorkload = (key, value) => setDocument(current => ({
    ...current, workloads: { ...current.workloads, [phase]: { ...current.workloads[phase], [key]: value } },
  }));
  const updateImage = (key, value) => updateWorkload('image', { ...workload.image, [key]: value });
  const updateInspection = (key, value) => updateWorkload('runtimeHttpInspection', { ...inspection, [key]: value });
  const updateOption = (key, value) => setOptions(current => ({ ...current, [key]: value }));
  const toggleList = (key, value, enabled) => updateWorkload(key, enabled
    ? [...new Set([...(workload[key] || []), value])]
    : (workload[key] || []).filter(item => item !== value));
  const save = async () => {
    if (metadataLoading) throw new Error('Wait for the selected Dockerfile metadata to load before saving.');
    if (Object.keys(issues).length) throw new Error(Object.values(issues).join('\n'));
    if (!dirty && snapshot.configured !== false) return snapshot;
    const result = await setupRequest('/state', {
      method: 'PUT', body: { document, revision: snapshot.revision ?? snapshot.document.revision, featureSnapshots: snapshot.featureSnapshots || {} },
    });
    setSnapshot(result);
    setDocument(clone(result.document));
    setConflict(false);
    return result;
  };
  const saveClick = async () => {
    setBusy(true); setError(''); setNotice('');
    try { await save(); setNotice('Project settings saved.'); }
    catch (failure) { reportError(failure); }
    finally { setBusy(false); }
  };
  const run = async (action, actionOptions = {}, selectedPhase = phase) => {
    if (busy || activeJob) return;
    setBusy(true); setError(''); setNotice('');
    try {
      const state = ['adopt-source', 'refresh', 'signing'].includes(action) ? snapshot : await save();
      const result = await setupRequest('/jobs', {
        method: 'POST', body: { action, phase: selectedPhase, revision: state.revision ?? state.document.revision, options: actionOptions },
      });
      const job = result.job || result;
      setJobs(current => [job, ...current.filter(item => item.id !== job.id)]);
      setSelectedJob(job.id);
      setJobDetail(job);
      setSection('activity');
    } catch (failure) { reportError(failure); }
    finally { setBusy(false); }
  };
  const stop = async job => {
    try { await setupRequest(`/jobs/${encodeURIComponent(job.id)}/stop`, { method: 'POST', body: {} }); }
    catch (failure) { reportError(failure); }
  };
  const refreshCaptures = async () => {
    try {
      const result = await setupRequest('/captures');
      setCaptures(result.captures || []); setCaptureErrors(result.errors || []);
    } catch (failure) { reportError(failure); }
  };
  const captureAction = async (capture, action) => {
    const opened = action === 'open' ? window.open('about:blank', '_blank') : null;
    if (opened) opened.opener = null;
    try {
      const result = await setupRequest(`/captures/${encodeURIComponent(capture.captureId)}/${action}`, { method: 'POST', body: {} });
      if (action === 'open' && result.url) {
        const target = new URL(result.url);
        if (target.protocol !== 'http:' || target.hostname !== '127.0.0.1') throw new Error('Capture returned an invalid local desktop address');
        if (opened) opened.location.href = target.href;
        else setNotice(`Open the private viewer: ${target.href}`);
      } else if (action === 'open') throw new Error('Capture viewer did not return a private address');
      if (action === 'reconcile') setCaptureReport(result);
      await refreshCaptures();
    } catch (failure) { opened?.close(); reportError(failure); }
  };
  const savePreferences = async () => {
    setBusy(true); setError('');
    try {
      if (Object.keys(issues).length) throw new Error(Object.values(issues).join('\n'));
      const result = await setupRequest('/preferences', { method: 'PUT', body: { ...preferences, expected: savedPreferences } });
      setPreferences(result); setSavedPreferences(clone(result)); setNotice('Commands and aliases saved.');
    } catch (failure) { reportError(failure); }
    finally { setBusy(false); }
  };
  const saveHost = async () => {
    setBusy(true); setError('');
    try {
      if (Object.keys(issues).length) throw new Error(Object.values(issues).join('\n'));
      const result = await setupRequest('/host', { method: 'PUT', body: { profile: hostSettings, expected: hostSnapshot } });
      setHostSnapshot(result.document); setHostSettings(clone(result.document.profile)); setNotice('Host settings saved.');
    } catch (failure) { reportError(failure); }
    finally { setBusy(false); }
  };
  const profileOptions = profileRequestOptions(phase, options.kind, options.duration);
  const compatibilityIssues = snapshot?.compatibility?.workloads?.[phase] || [];
  const availability = workload ? environmentAvailability(phase, workload, options.kind, document.imageGraph) : {};
  if (!dirty && compatibilityIssues.length) {
    availability.run ||= 'Resolve the configuration issues shown below before running this environment.';
    availability.profile ||= 'Resolve the configuration issues shown below before profiling this environment.';
  }
  const openProfiling = () => {
    setSection('network');
    setTimeout(() => profileKindInput.current?.focus(), 0);
  };
  const features = Array.isArray(catalog.features) ? catalog.features : catalog.features?.capabilities || [];
  const availableImages = Array.isArray(catalog.images) ? catalog.images : [];

  if (!document || !workload) return <div className={`${styles.app} ${styles.loading}`}><div>
    <Head><title>Nosh setup</title></Head>
    <h1>Nosh setup</h1>
    {error ? <><p className={styles.error} role="alert">{error}</p><p>Open this workspace with <code>nosh setup</code> to establish a local session.</p><button onClick={() => load().catch(reportError)}>Reconnect</button></>
      : <p className={styles.muted}>Opening your local workspace…</p>}
  </div></div>;

  return <ValidationContext.Provider value={error}><div className={styles.app}>
    <Head><title>{titles[section]} · Nosh setup</title><meta name="referrer" content="no-referrer" /></Head>
    <header className={styles.header}><div className={styles.brand}><span className={styles.logo}>N</span><div><strong>nosh <span className={styles.muted}>/ setup</span></strong><small>Your local workspace</small></div></div><span className={styles.local}>● 127.0.0.1 only</span></header>
    <div className={styles.layout}>
      <aside className={styles.sidebar}><nav aria-label="Setup sections">{sections.map(([key, label]) => <button key={key} aria-current={section === key ? 'page' : undefined} onClick={() => setSection(key)}>{label}</button>)}</nav><div className={styles.sidebarFooter}>Workspace<code>{snapshot.workspace || snapshot.path}</code><br />Settings<code>.nosh/setup.json</code><br />Revision {snapshot.revision ?? snapshot.document.revision}</div></aside>
      <main className={styles.main}>
        <div className={styles.heading}><div><div className={styles.eyebrow}>{phaseNames[phase]} environment / {enforcementLabel(workload.mode)}</div><h1>{titles[section]}</h1><p className={styles.muted}>{descriptions[section]}</p></div><div className={styles.actions}><span className={styles.muted}>{dirty ? 'Unsaved changes' : 'Saved'}</span><button className={styles.primary} disabled={editingLocked} onClick={saveClick}>Save project</button></div></div>
        {error && <div className={styles.error} role="alert"><p>{error}</p>{conflict && <><p>Your draft is preserved. Reload only when you are ready to discard it and read the latest settings.</p><button onClick={() => { if (window.confirm('Discard your local draft and reload saved settings?')) load().catch(reportError); }}>Reload saved settings</button></>}</div>}
        {notice && <div className={styles.success} role="status">{notice}</div>}
        <div className={styles.toolbar}>
          <div className={styles.phase} data-phase={phase} role="group" aria-label="Environment">{phases.map(item => <button key={item} aria-pressed={phase === item} onClick={() => setPhase(item)}>{item.toUpperCase()}</button>)}</div>
          <div className={styles.enforcement}>
            <div className={styles.row} role="group" aria-label="Policy enforcement">
              <span>Policy enforcement:</span>
              <ControlHint reason={availability.network} label="Network enforcement"><Check label="Network" checked={workload.mode === 'enforce'} disabled={editingLocked || Boolean(availability.network)} onChange={enabled => setDocument(current => setNetworkEnforcement(current, phase, enabled))} /></ControlHint>
              <ControlHint reason={availability.tools} label="Executable enforcement"><Check label="Executables" ariaLabel="Executable enforcement" checked={false} disabled /></ControlHint>
            </div>
            <small className={styles.muted}>Requested for future runs; live protection is checked at launch.</small>
          </div>
          <div className={styles.actions}>
            <ActionButton reason={availability.compose} disabled={editingLocked} onClick={() => run('compose')}>Compose</ActionButton>
            <ActionButton reason={availability.run} disabled={editingLocked} onClick={() => run(phase === 'build' ? 'build' : 'start')}>Run</ActionButton>
            <button disabled={editingLocked} onClick={openProfiling}>Profile…</button>
          </div>
        </div>
        {['observe', 'audit'].includes(workload.mode) && <div className={styles.notice}>
          <p>{enforcementLabel(workload.mode)}: Run uses this saved setting. Use Unenforced to stop using this saved setting.</p>
          <button disabled={editingLocked} onClick={() => setDocument(current => setNetworkEnforcement(current, phase, false))}>Use Unenforced</button>
        </div>}

        <section hidden={section !== 'project'} aria-label="Project overview">
          <div className={styles.cards}>{phases.map(item => {
            const selected = document.workloads[item];
            return <article className={styles.panel} key={item}><div className={styles.split}><h2>{phaseNames[item]} environment</h2><span className={styles.badge}>{enforcementLabel(selected.mode)}</span></div><div className={styles.imageName}>{imageReference(document, selected.image) || 'Choose an image'}</div>{selected.displayName && selected.displayName !== `${phaseNames[item]} environment` && <p>{selected.displayName}</p>}<button onClick={() => { setPhase(item); setSection('images'); }}>Configure {item.toUpperCase()} →</button></article>;
          })}</div>
          <article className={styles.panel}><h2>Start with an environment</h2><p>Choose an image, services, and tools for each environment. Compose prepares its image; Run executes its command. Profile collects evidence for review without changing saved policy settings.</p><div className={styles.actions}><button onClick={() => setSection('images')}>Configure images &amp; features</button><button onClick={() => setSection('network')}>Review network policy</button><button onClick={() => setSection('tools')}>Review agent activity</button></div></article>
          {snapshot.sourceBinding?.status && snapshot.sourceBinding.status !== 'bound' && <article className={styles.panel}><h2>Project source</h2><p>{snapshot.sourceBinding.status}</p><pre className={styles.log}>{JSON.stringify(snapshot.sourceBinding, null, 2)}</pre><button disabled={editingLocked} onClick={() => { if (window.confirm('Adopt the displayed source and workspace identities?')) run('adopt-source'); }}>Adopt this source</button></article>}
        </section>

        <section hidden={section !== 'images'} aria-label="Environment editor">
          {compatibilityIssues.length > 0 && <article className={styles.panel} role="alert"><h2>Saved configuration needs attention</h2><p>These selections are preserved. Correct the affected environment or image, then save.</p>{compatibilityIssues.map((issue, index) => <pre key={`${issue.field}:${index}`} className={styles.log}>{issue.message}</pre>)}</article>}
          <ImageGraph document={document} onChange={setDocument} catalog={catalog} phase={phase}
            workspace={snapshot.workspace}
            disabled={editingLocked} active={section === 'images'} jobs={jobs}
            globalImage={preferences?.defaults?.devImage || ''}
            onCompose={nodeId => run('compose-image', { nodeId })} />
          {phase !== 'build' && <article className={styles.panel}><fieldset disabled={editingLocked}>
            <legend>Runtime HTTP inspection</legend>
            <Field label="Inspector" hint="Applies when this environment starts in Unenforced mode."><select value={inspection.provider} onChange={event => updateInspection('provider', event.target.value)}><option value="none">Disabled</option><option value="mitmproxy">mitmproxy</option><option value="burp">Burp Community</option></select></Field>
            {inspection.provider !== 'none' && <>
              <Field label="Collector failure"><select value={inspection.failureMode} onChange={event => updateInspection('failureMode', event.target.value)}><option value="best-effort">Best effort — keep the workload running</option><option value="required">Required — stop the workload</option></select></Field>
              <JsonField {...jsonProps} fieldKey={`${phase}.inspectionRules`} label="Keyword rules" value={inspection.rules} onChange={value => updateInspection('rules', value)} hint={'Use an array such as [{"id":"error","keyword":"failed"}]. Matches and digests are recorded as data streams.'} rows={3} />
              <Check label="Retain a bounded private archive of headers and bodies" checked={inspection.archive} onChange={value => updateInspection('archive', value)} />
            </>}
          </fieldset></article>}
          <article className={styles.panel}><fieldset disabled={editingLocked}>
            <Field field={`workloads.${phase}.displayName`} label="Environment label" hint="Optional display label for this environment. It is separate from the Docker image name and tag."><input value={workload.displayName || ''} onChange={event => updateWorkload('displayName', event.target.value)} placeholder={`${phaseNames[phase]} environment`} maxLength={128} /></Field>
          </fieldset></article>
          <div className={styles.grid}>
            <article className={styles.panel}><fieldset disabled={editingLocked}><legend>Image</legend>{phase === 'dev' && <><button type="button" onClick={() => updateWorkload('image', { source: 'existing', reference: '', target: '', context: '.', dockerfile: '', features: workload.image.features || [] })}>Use global default</button><p>Effective image: {imageReference(document, workload.image) || preferences?.defaults?.devImage || 'Not selected'} ({imageReference(document, workload.image) ? 'Project' : preferences?.defaults?.devImage ? 'Global default' : 'Not selected'})</p></>}
              <Field field={`workloads.${phase}.image.source`} label="Image source"><select value={workload.image.source} onChange={event => {
                const source = event.target.value;
                if (source === 'managed') { setDocument(current => assignImage(current, phase, current.imageGraph.nodes[0].id)); return; }
                const image = workload.image.source === 'managed'
                  ? { source, reference: imageReference(document, workload.image), features: [], dockerfile: '', context: '.', target: source === 'recipe' ? 'feature-base' : '' }
                  : { ...workload.image, source };
                if (source !== 'dockerfile') delete image.baseImage;
                updateWorkload('image', image);
              }}><option value="managed" disabled={!document.imageGraph?.nodes?.length}>Image from graph</option><option value="recipe">Nosh recipe</option><option value="existing">Existing local image</option><option value="dockerfile">Project Dockerfile</option></select></Field>
              {workload.image.source === 'managed' ? <Field label="Image from graph"><select value={workload.image.nodeId} onChange={event => setDocument(current => assignImage(current, phase, event.target.value))}>{(document.imageGraph?.nodes || []).map(node => <option key={node.id} value={node.id}>{node.label} — {node.tag}</option>)}</select><small>Edit its base and feature chain above. Compose prepares this image and its ancestors.</small></Field> : <>
              <Field field={`workloads.${phase}.image.reference`} inputId="setup-image-reference" label={workload.image.source === 'existing' ? 'Image to use' : 'Image to create'} hint={workload.image.source === 'existing' ? 'Choose an existing local Docker image by name and tag, such as notty-dev:latest.' : 'Docker image name and tag to create with Compose, such as notty-dev:latest.'}>
                <ImagePicker key={`${phase}:${workload.image.source}`} id="setup-image-reference"
                  label={workload.image.source === 'existing' ? 'Image to use' : 'Image to create'}
                  value={workload.image.reference || ''} images={availableImages}
                  disabled={editingLocked || section !== 'images'} onChange={reference => updateImage('reference', reference)} />
              </Field>
              {workload.image.source !== 'existing' && <>
                <Field field={`workloads.${phase}.image.context`} label="Image source folder" hint="Folder to use as the Docker build context, relative to this project."><input value={workload.image.context || ''} onChange={event => updateImage('context', event.target.value)} /></Field>
                {workload.image.source === 'dockerfile' && <Field field={`workloads.${phase}.image.dockerfile`} label="Dockerfile"><input value={workload.image.dockerfile || ''} onChange={event => updateImage('dockerfile', event.target.value)} list="setup-dockerfiles" /><datalist id="setup-dockerfiles">{((catalog.dockerfiles || []).map(item => item.dockerfile)).map(file => <option key={file} value={file} />)}</datalist></Field>}
                <Field field={`workloads.${phase}.image.target`} label="Dockerfile stage" hint="Optional named stage in the Dockerfile."><input value={workload.image.target || ''} onChange={event => updateImage('target', event.target.value)} placeholder="feature-base" /></Field>
                {workload.image.source === 'dockerfile' && <Field field={`workloads.${phase}.image.baseImage`} label="Base image" hint="Optional explicit base image."><input value={workload.image.baseImage || ''} onChange={event => { const next = { ...workload.image }; if (event.target.value) next.baseImage = event.target.value; else delete next.baseImage; updateWorkload('image', next); }} /></Field>}
                {features.length > 0 ? ['Services', 'Tools'].map(group => <div key={group}>
                  <h3>{group}</h3>
                  <p><small>{group === 'Services' ? 'Included services, such as collab and notty. Configure their network permissions separately.' : 'Installed agents and command-line software. Installation does not grant permission to execute.'}</small></p>
                  <div className={styles.checks}>{features.filter(feature => (feature.category === 'service') === (group === 'Services')).map(feature => {
                    const id = typeof feature === 'string' ? feature : feature.id;
                    return <Check key={id} label={feature.label || id} checked={workload.image.features.includes(id)} onChange={enabled => updateImage('features', enabled ? [...new Set([...workload.image.features, id])] : workload.image.features.filter(item => item !== id))} />;
                  })}</div>
                </div>) : <JsonField {...jsonProps} label="Features (services and tools)" fieldKey={`${phase}.features`} value={workload.image.features} onChange={value => updateImage('features', value)} rows={3} />}
                {workload.image.features.filter(name => !(catalog.features || []).some(feature => feature.id === name)).map(name => <Check key={name} label={`Unavailable: ${name}`} checked onChange={() => updateImage('features', workload.image.features.filter(item => item !== name))} />)}
              </>}
              </>}
              {catalog.imageError && <p className={styles.muted}>{catalog.imageError}</p>}
              <Field label="Copy image settings from"><select value="" onChange={event => { if (event.target.value) updateWorkload('image', clone(document.workloads[event.target.value].image)); }}><option value="">Choose an environment…</option>{phases.filter(item => item !== phase).map(item => <option key={item} value={item}>{phaseNames[item]}</option>)}</select></Field>
            </fieldset></article>
            <article className={styles.panel}><fieldset disabled={editingLocked}><legend>Command &amp; access</legend>
              <JsonField {...jsonProps} label="Command to run" fieldKey={`${phase}.command`} value={workload.command} onChange={value => updateWorkload('command', value)} hint={'JSON argument array, for example ["bash", "./build.sh"]. An empty array uses the image default for DEV/RUN. BUILD Run needs a command or archive output; Compose prepares its image.'} rows={4} />
              <Field field={`workloads.${phase}.workingDirectory`} label="Run from folder" hint="Absolute path inside the container, such as /workspace."><input value={workload.workingDirectory || ''} onChange={event => updateWorkload('workingDirectory', event.target.value)} placeholder="/workspace" /></Field>
              {phase === 'dev' && <><h3>Keep agent logins &amp; settings</h3><div className={styles.checks}>{['codex', 'claude', 'gemini', 'antigravity'].map(agent => <Check key={agent} label={agent} checked={workload.agentState?.includes(agent)} onChange={enabled => toggleList('agentState', agent, enabled)} />)}</div><h3>Shared host folders</h3><div className={styles.checks}>{mountPresets.map(([id, label]) => <Check key={id} label={label} disabled={workload.mode !== 'unmanaged' && !workload.hostMounts?.includes(id)} checked={workload.hostMounts?.includes(id)} onChange={enabled => toggleList('hostMounts', id, enabled)} />)}</div></>}
              {phase !== 'build' && <><h3>Host access</h3>{[['x11', 'X11 display'], ['hostIpc', 'Host IPC'], ['dri', 'DRI graphics devices']].map(([key, label]) => <Check key={key} label={label} checked={workload[key]} disabled={!workload[key] && (workload.mode !== 'unmanaged' || Boolean(hostAccessUnavailable(workload, document.imageGraph)))} onChange={value => updateWorkload(key, value)} />)}<p>{hostAccessUnavailable(workload, document.imageGraph) || 'Host display, IPC, and graphics access require Unenforced operation.'}</p></>}
              {phase === 'build' && <JsonField {...jsonProps} label="Artifact paths" fieldKey="build.artifactPaths" value={workload.artifactPaths || []} onChange={value => updateWorkload('artifactPaths', value)} hint="Workspace-relative output paths to preserve." rows={3} />}
            </fieldset></article>
          </div>
          {phase === 'build' && <article className={styles.panel}><fieldset disabled={editingLocked}><legend>Container image archive</legend><Check label="Produce an OCI or Docker image archive" checked={workload.containerImage?.enabled} onChange={enabled => updateWorkload('containerImage', { ...(workload.containerImage || { backend: 'auto', context: '.', dockerfile: 'Dockerfile', format: 'oci', network: 'none' }), enabled })} />{workload.containerImage?.enabled && <JsonField {...jsonProps} label="Archive build settings" fieldKey="build.containerImage" value={workload.containerImage} onChange={value => updateWorkload('containerImage', value)} hint="Choose auto, rootless-buildkit, or qemu. Host policy controls maximum resources and available backends." rows={12} />}</fieldset></article>}
          <article className={styles.panel}><details className={styles.details}><summary>Advanced project document</summary><fieldset disabled={editingLocked}><JsonField {...jsonProps} label="All project settings" fieldKey="document" value={document} onChange={value => { if ((value?.imageGraph && (!Array.isArray(value.imageGraph.nodes) || value.imageGraph.nodes.some(node => !node || typeof node.id !== 'string' || typeof node.tag !== 'string'))) || !value?.workloads || !phases.every(item => { const entry = value.workloads[item]; return entry?.image && (entry.image.source === 'managed' ? typeof entry.image.nodeId === 'string' : Array.isArray(entry.image.features)) && Array.isArray(entry.command) && Array.isArray(entry.policyInputs) && (!entry.agentState || Array.isArray(entry.agentState)) && (!entry.hostMounts || Array.isArray(entry.hostMounts)); })) throw new Error('Document must contain dev, build, and run environments with images and array fields for features, commands, policies, and mounts.'); setDocument(value); }} rows={25} hint="The same validated document saved to .nosh/setup.json. Saving validates every environment." /></fieldset></details></article>
        </section>

        <section hidden={section !== 'network'} aria-label="Network policy">
          <div className={styles.grid}><article className={styles.panel}><fieldset disabled={editingLocked}><legend>Profile {phase.toUpperCase()}</legend>
            <p>Choose the evidence to collect before starting. Review and activation are separate steps.</p>
            <Field label="What to collect"><select ref={profileKindInput} value={options.kind} onChange={event => updateOption('kind', event.target.value)}>
              {evidenceKinds.map(([kind, label]) => <option key={kind} value={kind} disabled={Boolean(profileUnavailable(phase, workload, kind))}>{label}</option>)}
            </select></Field>
            <ul className={styles.profileHelp}>{evidenceKinds.map(([kind, label]) => {
              const reason = profileUnavailable(phase, workload, kind);
              return reason ? <li key={kind}>{label}: {reason}</li> : null;
            })}</ul>
            {options.kind === 'tools' ? <p>Collect recorded DEV agent calls for review. This does not approve future calls or enforce executable permissions.</p> : <>
              {options.kind === 'exec' && <p>Collect executable inventory alongside network observations. Inventory does not grant or deny execution.</p>}
              {phase !== 'build' && <Field label="Observation duration (seconds)" hint="Leave empty for an interactive capture. Stop the action when you finish."><input type="number" min="1" max="86400" value={options.duration} onChange={event => updateOption('duration', event.target.value)} /></Field>}
              <Field field={`workloads.${phase}.httpCapture`} label="Profiling HTTPS capture" hint="Applies to network and executable profiling."><select value={workload.httpCapture || 'none'} onChange={event => updateWorkload('httpCapture', event.target.value)}><option value="none">None</option><option value="mitmproxy">mitmproxy</option><option value="burp">Burp Community</option></select></Field>
            </>}
            <ActionButton reason={availability.profile} disabled={editingLocked} onClick={() => run('profile', profileOptions)}>{options.kind === 'tools' ? 'Collect agent history' : 'Start profiling'}</ActionButton>
          </fieldset></article>
          <article className={styles.panel}><fieldset disabled={editingLocked}><legend>Review and activate</legend><Field label="Capture revision"><input value={options.learnedRevision} onChange={event => updateOption('learnedRevision', event.target.value)} placeholder="Exact revision from profiling output" /></Field><button disabled={phase === 'build' || !options.learnedRevision} onClick={() => run('review', { revision: options.learnedRevision })}>Open network review</button><Field label="Network review ID"><input value={options.review} onChange={event => updateOption('review', event.target.value)} placeholder="Network review ID" /></Field><Field label="Reviewed decision fingerprint (SHA-256)"><input value={options.decisionDigest} onChange={event => updateOption('decisionDigest', event.target.value)} placeholder="sha256:…" /></Field><button disabled={phase === 'build' || !options.review || !options.decisionDigest} onClick={() => { if (window.confirm('Verify and activate this exact reviewed network decision for future runs?')) run('activate', { review: options.review, decisionDigest: options.decisionDigest, confirmed: true }); }}>Verify and activate</button><p>Activation is separate from saving a review. BUILD enforcement is unavailable.</p></fieldset></article></div>
          <article className={styles.panel}><h2>Open reviews</h2><ReviewLinks reviews={snapshot.reviews} kind="net" /></article>
          <article className={styles.panel}><fieldset disabled={editingLocked}><legend>MCP connection rules</legend><p>Select services and where they run to save connection rules for review. Saving rules does not start services, publish ports, or activate network permissions.</p><div className={styles.grid}><div><Field label="Rule name"><input value={mcp.name} onChange={event => setMcp(current => ({ ...current, name: event.target.value }))} /></Field><Field label="Rule revision"><input value={mcp.revision} onChange={event => setMcp(current => ({ ...current, revision: event.target.value }))} placeholder="v1" /></Field><Check label="Collab · 1337" checked={mcp.collab} onChange={collab => setMcp(current => ({ ...current, collab }))} /><Check label="Notty · 3000" checked={mcp.notty} onChange={notty => setMcp(current => ({ ...current, notty }))} /></div><div><Field label="Destination"><input value={mcp.destination} onChange={event => setMcp(current => ({ ...current, destination: event.target.value }))} /></Field><Field label="Service location"><select value={mcp.topology} onChange={event => setMcp(current => ({ ...current, topology: event.target.value }))}>{[['same-container', 'This container'], ['container', 'Another container'], ['host', 'Host machine'], ['external', 'External service']].map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select></Field><Field label="Direction"><select value={mcp.direction} onChange={event => setMcp(current => ({ ...current, direction: event.target.value }))}><option value="egress">Egress</option><option value="ingress">Ingress</option></select></Field></div></div><button disabled={!mcp.revision || (!mcp.collab && !mcp.notty)} onClick={() => run('policies-mcp', mcp)}>Save MCP rules for review</button></fieldset></article>
          <article className={styles.panel}><fieldset disabled={editingLocked}><legend>Reusable network rules</legend><p>Include rules in this environment’s review. Saving these references does not activate them.</p>
            {(catalog.policyInputs || []).length > 0 && <div className={styles.tableWrap}><table className={styles.table}><thead><tr><th>Policy</th><th>Revision</th><th /></tr></thead><tbody>{catalog.policyInputs.map(reference => {
              const attached = workload.policyInputs.some(item => item.name === reference.name && item.revision === reference.revision && item.type === reference.type);
              return <tr key={`${reference.type}:${reference.name}:${reference.revision}`}><td>{reference.name}</td><td>{reference.revision}</td><td><button onClick={() => updateWorkload('policyInputs', attached ? workload.policyInputs.filter(item => !(item.name === reference.name && item.revision === reference.revision && item.type === reference.type)) : [...workload.policyInputs, reference])}>{attached ? `Remove from ${phase.toUpperCase()} review` : `Include in ${phase.toUpperCase()} review`}</button></td></tr>;
            })}</tbody></table></div>}
            <JsonField {...jsonProps} label={`${phase.toUpperCase()} network rule references`} fieldKey={`${phase}.policyInputs`} value={workload.policyInputs} onChange={value => updateWorkload('policyInputs', value)} hint="Exact type, name, revision, and digest of the rules included for review. Review and activation are separate steps." rows={7} /></fieldset></article>
        </section>

        <section hidden={section !== 'tools'} aria-label="Agent activity & filesystem policy">
          <article className={styles.panel}><h2>Agent history</h2><p>Collect recorded DEV agent calls, then review their filesystem destinations. History and classifications are informational: they do not allow, ask for approval, or block future calls. Filesystem policy controls access in future DEV containers. Executable enforcement is not currently implemented.</p><div className={styles.actions}><ActionButton reason={profileUnavailable(phase, workload, 'tools')} disabled={editingLocked} onClick={() => run('profile', { kind: 'tools' })}>Collect agent history</ActionButton><button disabled={editingLocked} onClick={() => run('tools-review')}>Review agent activity</button><button disabled={editingLocked} onClick={() => run('tools-status')}>Filesystem policy status</button></div></article>
          <article className={styles.panel}><h2>Open reviews</h2><ReviewLinks reviews={snapshot.reviews} kind="tools" /></article>
          <article className={styles.panel}><fieldset disabled={editingLocked}><legend>Check and apply filesystem policy</legend><Field label="Agent activity review"><select value={options.toolReview} onChange={event => updateOption('toolReview', event.target.value)}><option value="">Choose a review…</option>{(snapshot.reviews || []).filter(review => review.kind === 'tools').map(review => <option key={review.id} value={review.id}>{review.name || review.id}</option>)}</select></Field><Field label="Filesystem policy fingerprint (SHA-256)"><input value={options.policyDigest} onChange={event => updateOption('policyDigest', event.target.value)} placeholder="sha256:…" /></Field><div className={styles.actions}><button disabled={!options.toolReview} onClick={() => run('tools-check', { review: options.toolReview })}>Check filesystem policy</button><button disabled={!options.toolReview || !options.policyDigest} onClick={() => { if (window.confirm('Verify and apply this exact saved filesystem policy for future DEV containers?')) run('tools-apply', { review: options.toolReview, policyDigest: options.policyDigest, confirmed: true }); }}>Apply filesystem policy</button></div></fieldset></article>
        </section>

        <section hidden={section !== 'ci'} aria-label="CI and transfers">
          <div className={styles.grid}><article className={styles.panel}><fieldset disabled={editingLocked}><legend>Export</legend><Field label="Output path" hint="Relative to this workspace."><input value={options.transferPath} onChange={event => updateOption('transferPath', event.target.value)} /></Field><div className={styles.actions}><button onClick={() => run('settings-export', { output: options.transferPath })}>Export environment configuration</button><button onClick={() => run('export', { output: options.transferPath })}>Export verification snapshot</button><button onClick={() => run('policies-export', { output: options.transferPath })}>Export network rule library</button></div><p>Environment configuration can be used with Run saved BUILD. A verification snapshot records pinned images and policy references for inspection; it cannot be run.</p></fieldset></article>
          <article className={styles.panel}><fieldset disabled={editingLocked}><legend>Import</legend><Field label="Input path" hint="Existing workspace-relative JSON file."><input value={options.importPath} onChange={event => updateOption('importPath', event.target.value)} /></Field><div className={styles.actions}><button disabled={!options.importPath} onClick={() => { if (window.confirm('Import environment configuration from this file?')) run('settings-import', { profile: options.importPath }); }}>Import environment configuration</button><button disabled={!options.importPath} onClick={() => run('policies-import', { file: options.importPath, ...(options.policyName ? { name: options.policyName } : {}), ...(options.policyRevision ? { revision: options.policyRevision } : {}), kind: options.policyKind })}>Import network rules</button></div><Field label="Policy name"><input value={options.policyName} onChange={event => updateOption('policyName', event.target.value)} /></Field><Field label="Policy revision"><input value={options.policyRevision} onChange={event => updateOption('policyRevision', event.target.value)} /></Field><Field label="Policy kind"><select value={options.policyKind} onChange={event => updateOption('policyKind', event.target.value)}>{[['image-build', 'Image composition'], ['agent-runtime', 'Agent connections'], ['mcp-runtime', 'MCP connections'], ['dev-runtime', 'DEV connections'], ['build-runtime', 'BUILD connections'], ['run-runtime', 'RUN connections']].map(([kind, label]) => <option key={kind} value={kind}>{label}</option>)}</select></Field></fieldset></article></div>
          <article className={styles.panel}><fieldset disabled={editingLocked}><legend>Transfer configuration, rules, or agent history</legend><Field label="Transfer category"><select value={options.transferCategory} onChange={event => updateOption('transferCategory', event.target.value)}><option value="ci">Environment configuration</option><option value="settings">Host settings</option><option value="net">Network rule library</option><option value="tools">Agent history &amp; filesystem policy</option></select></Field><p>Use the import and output paths above. Imported policy is never activated automatically.</p><div className={styles.actions}><button disabled={!options.transferPath} onClick={() => run('transfer', { category: options.transferCategory, operation: 'export', file: options.transferPath })}>Export selected category</button><button disabled={!options.importPath} onClick={() => { if (window.confirm('Import the selected category from this file?')) run('transfer', { category: options.transferCategory, operation: 'import', file: options.importPath }); }}>Import selected category</button></div></fieldset></article>
          <article className={styles.panel}><fieldset disabled={editingLocked}><legend>Run a saved build configuration</legend><Field label="Environment configuration file" hint="Use a file from Export environment configuration. A verification snapshot cannot be run."><input value={options.ciProfile} onChange={event => updateOption('ciProfile', event.target.value)} placeholder=".nosh/settings-export.json" /></Field><Field label="Results directory" hint="Project-relative folder for build results and verification evidence."><input value={options.ciOutput} onChange={event => updateOption('ciOutput', event.target.value)} /></Field><button disabled={!options.ciProfile || !options.ciOutput} onClick={() => run('ci', { profile: options.ciProfile, outputDir: options.ciOutput }, 'build')}>Run saved BUILD</button></fieldset></article>
        </section>

        <section hidden={section !== 'settings'} aria-label="Settings">
          <article className={styles.panel}><h2>Host readiness and signing</h2><p>Check Guard, build backends, and signing readiness. Host installation, repair, and uninstall remain CLI operations.</p><div className={styles.actions}><button disabled={editingLocked} onClick={() => run('refresh')}>Refresh host status</button><button disabled={editingLocked} onClick={() => run('signing')}>Prepare signing</button></div><p style={{ marginTop: 16 }}>For host installation, run <code>nosh install</code> in your terminal.</p></article>
          {preferences && <article className={styles.panel}><fieldset disabled={editingLocked}><legend>Personal defaults and aliases</legend><label htmlFor="global-dev-image">Global default DEV image</label><ImagePicker id="global-dev-image" label="Global default DEV image" value={preferences.defaults?.devImage || ''} images={availableImages} disabled={editingLocked} onChange={devImage => setPreferences(current => ({ ...current, defaults: { ...current.defaults, devImage } }))} /><p>Used when the project has no DEV image. Leave empty to choose in Setup.</p><label>Tool downloads<select value={preferences.toolCache?.mode || 'prefer-cache'} onChange={event => setPreferences(current => ({ ...current, toolCache: { mode: event.target.value } }))}><option value="prefer-cache">Reuse cache; download missing tools</option><option value="cache-only">Cached tools only (metered connection)</option></select></label><p>Applies to Ollama, Codex, and Antigravity installers. Other build dependencies follow their existing network settings.</p><JsonField {...jsonProps} label="Default DEV command" fieldKey="preferences.devCommand" value={preferences.defaults?.devCommand || []} onChange={value => setPreferences(current => ({ ...current, defaults: { ...current.defaults, devCommand: value } }))} hint="Argument array used when the project has no DEV command." rows={3} /><div className={styles.grid}>{['project', 'global'].map(scope => <JsonField key={scope} {...jsonProps} label={`${scope === 'project' ? 'Project' : 'Personal'} aliases`} fieldKey={`preferences.aliases.${scope}`} value={preferences.aliases?.[scope] || {}} onChange={value => setPreferences(current => ({ ...current, aliases: { ...current.aliases, [scope]: value } }))} hint="Map each alias name to its Bash command." rows={6} />)}</div><button className={styles.primary} onClick={savePreferences}>Save commands &amp; aliases</button></fieldset></article>}
          {hostActions.length > 0 && <article className={styles.panel}><h2>Diagnostics and audit logs</h2><p>Run a check or open an audit stream in Activity. Stop ends a following stream.</p><div className={styles.grid}>{hostActions.map(action => <div key={action.key}><button disabled={editingLocked || Boolean(action.blocked)} onClick={() => run('host-action', { key: action.key })}>{action.label}</button><p><small>{action.blocked || action.detail}</small></p></div>)}</div></article>}
          {hostSettings && hostSchema && <article className={styles.panel}><fieldset disabled={editingLocked}><legend>Host configuration</legend><p>Private settings for this workspace, including build isolation policy and local tooling identities.</p><SchemaFields schema={hostSchema} value={hostSettings} onChange={setHostSettings} prefix="host" jsonProps={jsonProps} /><div className={styles.actions} style={{ marginTop: 20 }}><button className={styles.primary} onClick={saveHost}>Save host settings</button></div></fieldset></article>}
        </section>

        <section hidden={section !== 'activity'} aria-label="Activity">
          <article className={styles.panel}><div className={styles.split}><h2>HTTP captures</h2><button onClick={refreshCaptures}>Refresh captures</button></div>
            {captureErrors.map((message, index) => <p key={index} className={styles.error}>{message}</p>)}
            {captures.map(capture => <div key={capture.captureId} className={styles.actions}>
              <span>{capture.phase?.toUpperCase()} · {capture.provider} · {capture.state} · {capture.captureId}</span>
              {capture.runtimeInspection && <button onClick={() => captureAction(capture, 'reconcile')}>Reconcile</button>}
              {((capture.provider === 'burp' && !capture.stopped) || (capture.stopped && (capture.flowPath || capture.archiveAvailable))) && <button onClick={() => captureAction(capture, 'open')}>{capture.stopped ? 'Open archive' : 'Open Burp'}</button>}
              {!capture.runtimeInspection && (!capture.stopped || capture.viewer?.containerId) && <button className={styles.danger} onClick={() => captureAction(capture, 'stop')}>{capture.stopped ? 'Close archive' : 'Stop capture'}</button>}
            </div>)}
            {captureReport && <><h3>Reconciliation report</h3><pre className={styles.log}>{JSON.stringify(captureReport, null, 2)}</pre></>}
          </article>

          {jobs.length > 0 ? <article className={styles.panel}><div className={styles.split}><h2>Actions</h2><button disabled={busy} onClick={() => { if (window.confirm('Reload saved settings and discard local edits?')) load().then(() => setNotice('Settings reloaded from disk.')).catch(reportError); }}>Reload saved settings</button></div><p>Closing a tab leaves an action running. Use nosh setup open to reconnect, or use Stop to interrupt it.</p><div className={styles.tableWrap}><table className={styles.table}><thead><tr><th>Action</th><th>Environment</th><th>Status</th><th /></tr></thead><tbody>{jobs.map(job => <tr key={job.id}><td><button onClick={() => setSelectedJob(job.id)}>{actionLabel(job.action, job.phase)}</button></td><td>{job.phase?.toUpperCase()}</td><td>{job.status}{job.exitCode != null ? ` (${job.exitCode})` : ''}</td><td>{runningJob(job) && <button className={styles.danger} onClick={() => stop(job)}>Stop</button>}</td></tr>)}</tbody></table></div></article> : <p className={styles.empty}>Compose, run, or profile an environment to see its output here.</p>}
          {jobDetail && <article className={styles.panel}><div className={styles.split}><h2>{actionLabel(jobDetail.action, jobDetail.phase)} output</h2><span className={styles.badge}>{jobDetail.status}</span></div>{jobDetail.error && <p className={styles.error}>{jobDetail.error}</p>}<SetupTerminal job={jobDetail} onError={reportError} />{jobDetail.result && <pre className={styles.log}>{JSON.stringify(jobDetail.result, null, 2)}</pre>}</article>}
        </section>
        {activeJob && section !== 'activity' && <div className={styles.stickyActivity}><span>{actionLabel(activeJob.action, activeJob.phase)} · {activeJob.status}</span><button onClick={() => { setSelectedJob(activeJob.id); setSection('activity'); }}>View activity →</button></div>}
      </main>
    </div>
  </div></ValidationContext.Provider>;
}
