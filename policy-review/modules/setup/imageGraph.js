export const emptyGraph = () => ({ version: 1, nodes: [] });

export function imageReference(document, image) {
  return image?.source === 'managed'
    ? document.imageGraph?.nodes.find(node => node.id === image.nodeId)?.tag || 'Choose a graph image'
    : image?.reference || (image?.source === 'dockerfile' ? image.dockerfile : '') || '';
}

export function assignImage(document, phase, nodeId) {
  if (!document.imageGraph?.nodes.some(node => node.id === nodeId)) throw new Error('Choose an image in the graph.');
  return { ...document, workloads: { ...document.workloads, [phase]: {
    ...document.workloads[phase], image: { source: 'managed', nodeId },
  } } };
}

export function canParent(nodes, nodeId, parentId) {
  const seen = new Set([nodeId]);
  let current = parentId;
  while (current) {
    if (seen.has(current)) return false;
    seen.add(current);
    const node = nodes.find(item => item.id === current);
    if (!node) return false;
    current = node.parentId;
  }
  return true;
}

export function removeNode(document, nodeId) {
  if (document.imageGraph.nodes.some(node => node.parentId === nodeId)) throw new Error('Change the child images’ parents before removing this node.');
  if (Object.values(document.workloads).some(workload => workload.image.source === 'managed' && workload.image.nodeId === nodeId)) {
    throw new Error('Choose another image for the assigned environments before removing this node.');
  }
  const graph = { ...document.imageGraph, nodes: document.imageGraph.nodes.filter(node => node.id !== nodeId) };
  if (graph.positions) {
    graph.positions = { ...graph.positions };
    delete graph.positions[nodeId];
    if (!Object.keys(graph.positions).length) delete graph.positions;
  }
  return { ...document, imageGraph: graph };
}

export function nextTag(nodes, proposed) {
  const canonical = value => value.split('/').at(-1).includes(':') ? value : `${value}:latest`;
  const tags = new Set(nodes.map(node => canonical(node.tag)));
  let value = proposed;
  let index = 2;
  while (tags.has(canonical(value))) value = `${proposed.replace(/:[^/:]+$/, '')}-${index++}:latest`;
  return value;
}

export function addCurrent(document, phase, catalog, makeId, globalImage = '') {
  const selected = document.workloads[phase].image;
  if (selected.source === 'managed') throw new Error('This environment already uses a graph image.');
  const nodes = [...(document.imageGraph?.nodes || [])];
  const reference = selected.reference || (phase === 'dev' && selected.source === 'existing' ? globalImage : '');
  if (!reference) throw new Error('Choose an image name before adding this configuration.');
  const features = selected.source === 'existing' ? [] : catalog.filter(entry => selected.features.includes(entry.id));
  if (features.length !== (selected.source === 'existing' ? 0 : selected.features.length)) throw new Error('The configuration contains unknown features.');
  const finalTag = nextTag(nodes, reference);
  const stem = finalTag.replace(/:[^/:]+$/, '');
  let root;
  if (selected.source === 'existing') {
    const existing = nodes.find(node => node.tag === reference || node.tag === `${reference}:latest`);
    if (existing) return assignImage(document, phase, existing.id);
    root = { id: makeId(), kind: 'existing', label: reference, tag: reference };
  } else if (selected.source === 'recipe') {
    root = { id: makeId(), kind: 'recipe', label: `${phase.toUpperCase()} base`,
      tag: features.length ? nextTag(nodes, `${stem}-base:latest`) : finalTag, target: selected.target };
  } else {
    let parent;
    if (selected.baseImage) {
      parent = nodes.find(node => node.tag === selected.baseImage || node.tag === `${selected.baseImage}:latest`);
      if (!parent) {
        parent = { id: makeId(), kind: 'existing', label: selected.baseImage, tag: selected.baseImage };
        nodes.push(parent);
      }
    }
    root = { id: makeId(), kind: 'dockerfile', label: selected.dockerfile,
      tag: features.length ? nextTag(nodes, `${stem}-base:latest`) : finalTag,
      dockerfile: selected.dockerfile, context: selected.context, target: selected.target,
      ...(parent ? { parentId: parent.id, baseArg: 'NOSH_IMAGE' } : {}) };
  }
  nodes.push(root);
  let parentId = root.id;
  features.forEach((feature, index) => {
    const node = { id: makeId(), kind: 'feature', label: feature.label, feature: feature.id, parentId,
      tag: index === features.length - 1 ? finalTag : nextTag(nodes, `${stem}-${feature.id}:latest`) };
    nodes.push(node);
    parentId = node.id;
  });
  return assignImage({ ...document, imageGraph: { ...(document.imageGraph || emptyGraph()), nodes } }, phase, parentId);
}

export function moveImages(document, changes) {
  const graph = document.imageGraph;
  if (!graph) return document;
  const positions = { ...graph.positions };
  let moved = false;
  for (const { id, position } of changes) {
    if (!Number.isFinite(position?.x) || !Number.isFinite(position?.y) || !graph.nodes.some(node => node.id === id)) continue;
    if (positions[id]?.x === position.x && positions[id]?.y === position.y) continue;
    positions[id] = { x: position.x, y: position.y };
    moved = true;
  }
  return moved ? { ...document, imageGraph: { ...graph, positions } } : document;
}

export function layoutGraph(nodes) {
  const positions = {};
  const pending = new Set(nodes.map(node => node.id));
  let row = 0;
  const visit = (node, depth, seen = new Set()) => {
    if (!pending.has(node.id) || seen.has(node.id)) return;
    pending.delete(node.id);
    positions[node.id] = { x: depth * 310, y: row++ * 165 };
    const next = new Set([...seen, node.id]);
    nodes.filter(child => child.parentId === node.id).forEach(child => visit(child, depth + 1, next));
  };
  nodes.filter(node => !node.parentId).forEach(node => visit(node, 0));
  nodes.filter(node => pending.has(node.id)).forEach(node => visit(node, 0));
  return positions;
}
