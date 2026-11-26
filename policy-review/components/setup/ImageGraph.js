import { useEffect, useMemo, useRef, useState } from 'react';
import ReactFlow, { Background, Controls, Handle, MarkerType, Position } from 'reactflow';
import { setupRequest } from '../../modules/setup/client';
import { addCurrent, assignImage, canParent, emptyGraph, layoutGraph, moveImages, nextTag, removeNode } from '../../modules/setup/imageGraph';
import ImagePicker from './ImagePicker';
import styles from './ImageGraph.module.css';

const makeId = () => `image-${crypto.randomUUID()}`;
const featureText = values => Object.entries(values || {}).map(([name, version]) =>
  `${name}${['true', 'declared', 'cached'].includes(version) ? '' : ` (${version})`}`).join(', ');

function ImageNode({ data, selected }) {
  return <article className={`${styles.node} ${selected ? styles.selected : ''}`} role="button" tabIndex={0}
    aria-label={`${data.label}, ${data.tag}`} aria-pressed={selected}
    onKeyDown={event => { if (['Enter', ' '].includes(event.key)) { event.preventDefault(); event.stopPropagation(); data.select(data.id); } }}>
    <Handle type="target" position={Position.Left} isConnectable={false} />
    <small>{data.kind === 'existing' ? 'Local base' : data.kind === 'feature' ? 'Feature image' : data.kind === 'recipe' ? 'Nosh base' : 'Project Dockerfile'}</small>
    <strong>{data.label}</strong><span className={styles.tag}>{data.tag}</span>
    <span>{data.status || 'Draft'}</span>
    <small>{data.featureSummary || 'Feature declarations unknown'}</small>
    {data.environments && <small>{data.environments}</small>}
    <Handle type="source" position={Position.Right} isConnectable={false} />
  </article>;
}

const nodeTypes = { image: ImageNode };

function FeatureList({ label, values }) {
  return <div><h4>{label}</h4><p>{featureText(values) || 'None declared'}</p></div>;
}

export default function ImageGraph({ document, onChange, onCompose, catalog, phase, disabled, active, jobs, globalImage, workspace }) {
  const graph = document.imageGraph || emptyGraph();
  const graphKey = useMemo(() => JSON.stringify({ version: graph.version, nodes: graph.nodes }), [graph.version, graph.nodes]);
  const [selectedId, setSelectedId] = useState('');
  const [preview, setPreview] = useState({ nodes: [] });
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [refresh, setRefresh] = useState(0);
  const [feature, setFeature] = useState('node');
  const [flow, setFlow] = useState(null);
  const lastRefresh = useRef('');
  const completedJobs = jobs.filter(job => !['queued', 'starting', 'running', 'stopping'].includes(job.status)).map(job => `${job.id}:${job.status}`).join('|');
  const selected = graph.nodes.find(node => node.id === selectedId) || graph.nodes[0];
  const details = preview.nodes.find(node => node.id === selected?.id);
  const features = catalog.features || [];
  const automaticPositions = useMemo(() => layoutGraph(graph.nodes), [graph.nodes]);
  const positions = { ...automaticPositions, ...graph.positions };
  const structure = graph.nodes.map(node => `${node.id}:${node.parentId || ''}`).join('|');

  useEffect(() => {
    if (!active || !flow) return undefined;
    const frame = requestAnimationFrame(() => flow.fitView({ padding: 0.2 }));
    return () => cancelAnimationFrame(frame);
  }, [flow, active, structure]);

  useEffect(() => {
    if (!active) return undefined;
    let current = true;
    const controller = new AbortController();
    setLoading(true);
    setError('');
    const timer = setTimeout(async () => {
      try {
        const token = `${refresh}:${completedJobs}`;
        const result = await setupRequest('/image-graph', { method: 'POST', signal: controller.signal,
          body: { graph: JSON.parse(graphKey), refresh: lastRefresh.current !== token } });
        if (current) { setPreview(result); lastRefresh.current = token; }
      } catch (failure) {
        if (current && failure.name !== 'AbortError') { setError(failure.message); setPreview({ nodes: [] }); }
      } finally { if (current) setLoading(false); }
    }, 400);
    return () => { current = false; clearTimeout(timer); controller.abort(); };
  }, [graphKey, active, refresh, completedJobs]);

  const apply = operation => {
    try { onChange(operation()); setError(''); }
    catch (failure) { setError(failure.message); }
  };
  const patch = changes => onChange({ ...document, imageGraph: { ...graph,
    nodes: graph.nodes.map(node => node.id === selected.id ? { ...node, ...changes } : node) } });
  const add = kind => {
    const id = makeId();
    const entry = features.find(item => item.id === feature) || features[0];
    const label = kind === 'feature' ? entry?.label : kind === 'dockerfile' ? 'Project extension' : 'Base image';
    const projectName = (workspace?.split('/').filter(Boolean).at(-1) || 'project').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'project';
    const proposed = kind === 'feature' ? `${selected.tag.replace(/:[^/:]+$/, '')}-${entry.id}:latest`
      : `${projectName}-${kind === 'recipe' ? 'base' : 'extension'}:latest`;
    const node = { id, kind, label, tag: nextTag(graph.nodes, proposed) };
    if (kind === 'recipe') node.target = 'feature-base';
    if (kind === 'feature') { node.parentId = selected.id; node.feature = entry.id; }
    if (kind === 'dockerfile') {
      node.dockerfile = 'Dockerfile'; node.context = '.'; node.target = '';
      if (selected) { node.parentId = selected.id; node.baseArg = 'NOSH_IMAGE'; }
    }
    onChange({ ...document, imageGraph: { ...graph, nodes: [...graph.nodes, node] } });
    setSelectedId(id);
  };
  const setParent = parentId => {
    if (parentId && !canParent(graph.nodes, selected.id, parentId)) { setError('This parent would create a cycle.'); return; }
    const updated = { ...selected };
    if (parentId) { updated.parentId = parentId; if (updated.kind === 'dockerfile') updated.baseArg ||= 'NOSH_IMAGE'; }
    else { delete updated.parentId; delete updated.baseArg; }
    onChange({ ...document, imageGraph: { ...graph, nodes: graph.nodes.map(node => node.id === selected.id ? updated : node) } });
  };
  const changeBaseKind = kind => {
    const node = { id: selected.id, label: selected.label, tag: selected.tag, kind,
      ...(kind === 'recipe' ? { target: 'feature-base' } : {}) };
    onChange({ ...document, imageGraph: { ...graph, nodes: graph.nodes.map(item => item.id === selected.id ? node : item) } });
  };
  const visualNodes = graph.nodes.map(node => {
    const info = preview.nodes.find(item => item.id === node.id) || {};
    const job = [...jobs].reverse().find(item => item.imageNodeId === node.id);
    const jobStatus = job && ['running', 'stopping', 'failed', 'cancelled'].includes(job.status)
      ? { running: 'Building', stopping: 'Stopping', failed: 'Last build failed', cancelled: 'Last build cancelled' }[job.status] : '';
    return { id: node.id, type: 'image', position: positions[node.id], selected: selected?.id === node.id,
      ariaLabel: `${node.label}, ${node.tag}, ${jobStatus || info.status || 'Draft'}`, data: { ...node, ...info,
        select: setSelectedId,
        status: jobStatus || info.status,
        featureSummary: featureText(info.added) ? `Adds ${featureText(info.added)}` : featureText(info.features),
        environments: Object.entries(document.workloads).filter(([, value]) => value.image.source === 'managed' && value.image.nodeId === node.id).map(([name]) => name.toUpperCase()).join(' · '),
      } };
  });
  const edges = graph.nodes.filter(node => node.parentId).map(node => ({ id: `${node.parentId}-${node.id}`,
    source: node.parentId, target: node.id, markerEnd: { type: MarkerType.ArrowClosed }, label: 'inherits',
    style: { stroke: '#80bcbc' }, labelStyle: { fill: '#c9dddd' }, labelBgStyle: { fill: '#172525' } }));
  const removeReason = selected && (graph.nodes.some(node => node.parentId === selected.id)
    ? 'Change the child images’ parents first.' : Object.values(document.workloads).some(value => value.image.source === 'managed' && value.image.nodeId === selected.id)
      ? 'Assign another image to its environments first.' : '');

  return <article className={styles.manager} aria-label="Image inheritance manager">
    <div className={styles.heading}><div><h2>Image inheritance</h2><p>Select an image to inspect it. Drag cards to arrange them, then choose Save project to keep the layout.</p></div>
      <button type="button" onClick={() => setRefresh(value => value + 1)} disabled={loading}>Refresh images</button></div>
    <div className={styles.actions}>
      <button type="button" disabled={disabled} onClick={() => add('recipe')}>Add base</button>
      <label>Feature<select value={feature} disabled={disabled} onChange={event => setFeature(event.target.value)}>{features.map(item => <option key={item.id} value={item.id}>{item.label}</option>)}</select></label>
      <button type="button" disabled={disabled || !selected || !features.length} onClick={() => add('feature')}>Add feature</button>
      <button type="button" disabled={disabled} onClick={() => add('dockerfile')}>Add Dockerfile</button>
      <button type="button" disabled={disabled || document.workloads[phase].image.source === 'managed'} onClick={() => apply(() => addCurrent(document, phase, features, makeId, globalImage))}>Add current configuration</button>
      <button type="button" onClick={() => flow?.fitView({ padding: 0.2 })}>Fit graph</button>
    </div>
    {error && <p role="alert" className={styles.error}>{error}</p>}
    {preview.imageError && <p role="status">{preview.imageError}</p>}
    {!graph.nodes.length ? <p className={styles.empty}>Add a base image, then select it and add feature images. Changes are saved with your project settings.</p> : <>
      <div className={styles.workspace}>
        <div className={styles.canvas} aria-label="Image inheritance graph" aria-busy={loading}>
          <ReactFlow nodes={visualNodes} edges={edges} nodeTypes={nodeTypes} onInit={setFlow}
            onNodeClick={(_, node) => setSelectedId(node.id)}
            onNodesChange={changes => {
              const selectedNode = changes.find(change => change.type === 'select' && change.selected);
              if (selectedNode) setSelectedId(selectedNode.id);
              const moves = changes.filter(change => change.type === 'position' && change.position);
              if (!disabled && moves.length) onChange(current => moveImages(current, moves));
            }}
            nodesDraggable={!disabled} multiSelectionKeyCode={null} nodesConnectable={false} edgesFocusable={false} deleteKeyCode={null}
            fitView minZoom={0.15} maxZoom={1.5} attributionPosition="bottom-left">
            <Background color="#294343" gap={22} /><Controls showInteractive={false} />
          </ReactFlow>
        </div>
        {selected && <div className={styles.inspector}>
          <fieldset disabled={disabled}><legend>Selected image</legend>
            <label>Name<input value={selected.label} maxLength={128} onChange={event => patch({ label: event.target.value })} /></label>
            {['recipe', 'existing'].includes(selected.kind) && <label>Base source<select value={selected.kind} onChange={event => changeBaseKind(event.target.value)}><option value="recipe">Nosh recipe</option><option value="existing">Existing local image</option></select></label>}
            <label htmlFor="graph-image-tag">{selected.kind === 'existing' ? 'Image to use' : 'Image to create'}</label>
            <ImagePicker id="graph-image-tag" label="Image tag" value={selected.tag} images={catalog.images || []} disabled={disabled} onChange={tag => patch({ tag })} />
            {['feature', 'dockerfile'].includes(selected.kind) && <label>Inherits from<select value={selected.parentId || ''} onChange={event => setParent(event.target.value)}>
              {selected.kind === 'dockerfile' && <option value="">Dockerfile’s own base</option>}
              {graph.nodes.filter(node => canParent(graph.nodes, selected.id, node.id)).map(node => <option key={node.id} value={node.id}>{node.label} — {node.tag}</option>)}
            </select></label>}
            {selected.kind === 'feature' && <label>Feature<select value={selected.feature} onChange={event => patch({ feature: event.target.value, label: features.find(item => item.id === event.target.value)?.label || event.target.value })}>{!features.some(item => item.id === selected.feature) && <option value={selected.feature}>Unavailable: {selected.feature}</option>}{features.map(item => <option key={item.id} value={item.id}>{item.label}</option>)}</select></label>}
            {selected.kind === 'dockerfile' && <>
              <label>Dockerfile<input value={selected.dockerfile} list="graph-dockerfiles" onChange={event => patch({ dockerfile: event.target.value })} /></label>
              <datalist id="graph-dockerfiles">{(catalog.projectDockerfiles || (catalog.dockerfiles || []).map(item => item.dockerfile)).map(file => <option key={file} value={file} />)}</datalist>
              <label>Build context<input value={selected.context} onChange={event => patch({ context: event.target.value })} /></label>
              {selected.parentId && <label>Parent image argument<input value={selected.baseArg} onChange={event => patch({ baseArg: event.target.value })} /><small>Declared before FROM, for example ARG NOSH_IMAGE and FROM $&#123;NOSH_IMAGE&#125;.</small></label>}
            </>}
            {['recipe', 'dockerfile'].includes(selected.kind) && <label>Dockerfile stage<input value={selected.target} list="graph-stages" onChange={event => patch({ target: event.target.value })} /><datalist id="graph-stages">{(details?.stages || []).map(stage => <option key={stage} value={stage} />)}</datalist></label>}
            <div className={styles.actions}>{['dev', 'build', 'run'].map(name => <button type="button" key={name} onClick={() => apply(() => assignImage(document, name, selected.id))}>Use for {name.toUpperCase()}</button>)}</div>
            <button type="button" disabled={loading || Boolean(error) || selected.kind === 'existing' || details?.status === 'Invalid definition'} onClick={() => onCompose(selected.id)}>Compose selected</button>
            <button type="button" disabled={Boolean(removeReason)} onClick={() => apply(() => removeNode(document, selected.id))}>Remove from graph</button>
            {removeReason && <small>{removeReason}</small>}
          </fieldset>
          <div aria-live="polite" className={styles.features}>
            <p>{loading ? 'Updating preview…' : details?.status || 'Draft'} · {details?.featureKnowledge === 'reported' ? 'Reported by local image labels' : 'Declared features; not a package inventory'}</p>
            {!selected.parentId && details?.base && <p>Dockerfile base: {details.base}</p>}
            {details?.warnings?.map(message => <p className={styles.error} key={message}>{message}</p>)}
            <FeatureList label="Added here" values={details?.added} /><FeatureList label="Inherited" values={details?.inherited} />
            <FeatureList label="Version overrides" values={details?.overridden} /><FeatureList label="Disabled declarations" values={details?.disabled} />
            <FeatureList label="All declared features" values={details?.features} />
            {details?.imageId && <><FeatureList label="Reported by the last built image" values={details.reportedFeatures} /><small className={styles.identity}>{details.imageId}</small></>}
            {details?.builtParentImageId && <small className={styles.identity}>Built from {details.builtParentImageId}</small>}
            {details?.ancestry === 'unknown' && <p>Earlier image ancestry is unknown.</p>}
          </div>
        </div>}
      </div>
      <div className={styles.list} role="list" aria-label="Image list">{visualNodes.map(node => <div key={node.id} role="listitem"><button type="button" aria-pressed={selected?.id === node.id} onClick={() => setSelectedId(node.id)}><strong>{node.data.label}</strong><span>{node.data.tag}</span><small>{graph.nodes.find(item => item.id === node.id)?.parentId ? `Inherits from ${graph.nodes.find(item => item.id === graph.nodes.find(current => current.id === node.id).parentId)?.label || 'missing parent'}` : 'Base image'} · {node.data.status || 'Draft'}</small></button></div>)}</div>
    </>}
  </article>;
}
