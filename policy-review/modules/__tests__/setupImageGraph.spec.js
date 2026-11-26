import { describe, expect, it } from 'vitest';
import { addCurrent, assignImage, canParent, imageReference, layoutGraph, moveImages, nextTag, removeNode } from '../setup/imageGraph';

const base = { id: 'base', kind: 'existing', tag: 'nosh:latest', label: 'Base' };
const node = { id: 'node', kind: 'feature', feature: 'node', parentId: 'base', tag: 'project-node:latest', label: 'Node' };
const python = { id: 'python', kind: 'feature', feature: 'python', parentId: 'node', tag: 'project-python:latest', label: 'Python' };
const image = () => ({ source: 'recipe', reference: 'project-dev:latest', target: 'feature-base', features: ['python', 'node'], context: '.', dockerfile: '' });
const project = () => ({ imageGraph: { version: 1, nodes: [base, node, python] }, workloads: {
  dev: { image: image(), mode: 'unmanaged', command: ['bash'] }, build: { image: image() }, run: { image: image() },
} });
const catalog = [{ id: 'node', label: 'Node/npm' }, { id: 'python', label: 'Python' }];

describe('image inheritance editor', () => {
  it('assigns a node without duplicating its configuration or modifying other environments', () => {
    const document = project();
    const updated = assignImage(document, 'dev', 'python');
    expect(updated.workloads.dev.image).toEqual({ source: 'managed', nodeId: 'python' });
    expect(imageReference(updated, updated.workloads.dev.image)).toBe('project-python:latest');
    expect(updated.workloads.dev.command).toEqual(['bash']);
    expect(updated.workloads.run).toBe(document.workloads.run);
    expect(document.workloads.dev.image.source).toBe('recipe');
  });

  it('prevents self-parenting, cycles, and missing parent references', () => {
    const nodes = project().imageGraph.nodes;
    expect(canParent(nodes, 'base', 'python')).toBe(false);
    expect(canParent(nodes, 'node', 'node')).toBe(false);
    expect(canParent(nodes, 'python', 'base')).toBe(true);
    expect(canParent(nodes, 'python', 'missing')).toBe(false);
  });

  it('requires children and environments to be detached before deleting a definition', () => {
    const document = project();
    expect(() => removeNode(document, 'base')).toThrow(/parents/);
    const assigned = assignImage(document, 'dev', 'python');
    expect(() => removeNode(assigned, 'python')).toThrow(/environments/);
    expect(removeNode(document, 'python').imageGraph.nodes).toEqual([base, node]);
    expect(document.imageGraph.nodes).toHaveLength(3);
  });

  it('imports current selections in catalog order and retains the final tag', () => {
    const document = project();
    let id = 0;
    const updated = addCurrent(document, 'dev', catalog, () => `imported-${id++}`);
    const added = updated.imageGraph.nodes.slice(3);
    expect(added.map(item => item.feature || item.kind)).toEqual(['recipe', 'node', 'python']);
    expect(added[0].target).toBe('feature-base');
    expect(added[2].tag).toBe('project-dev:latest');
    expect(added[2].parentId).toBe(added[1].id);
    expect(updated.workloads.dev.image.nodeId).toBe(added[2].id);
    expect(document.imageGraph.nodes).toHaveLength(3);
  });

  it('reuses an existing base and imports a custom base override explicitly', () => {
    const document = project();
    document.workloads.dev.image = { ...image(), source: 'existing', reference: 'nosh:latest', features: [] };
    const reused = addCurrent(document, 'dev', catalog, () => 'unused');
    expect(reused.imageGraph.nodes).toHaveLength(3);
    expect(reused.workloads.dev.image.nodeId).toBe('base');
    document.workloads.dev.image = { ...image(), source: 'dockerfile', dockerfile: 'Dockerfile.dev', baseImage: 'nosh:latest', features: [] };
    const custom = addCurrent(document, 'dev', catalog, () => 'custom');
    expect(custom.imageGraph.nodes.at(-1)).toMatchObject({ parentId: 'base', baseArg: 'NOSH_IMAGE', dockerfile: 'Dockerfile.dev' });
  });

  it('lays out parents before children and keeps branching nodes distinct', () => {
    const sibling = { ...node, id: 'sibling' };
    const positions = layoutGraph([base, node, python, sibling]);
    expect(positions.base.x).toBeLessThan(positions.node.x);
    expect(positions.node.x).toBeLessThan(positions.python.x);
    expect(positions.node.y).not.toBe(positions.sibling.y);
    expect(positions.node.x).toBe(positions.sibling.x);
  });

  it('keeps drag coordinates in the draft without changing definitions or moving another card', () => {
    const original = project();
    const position = { x: -37.5, y: 242.25 };
    const moved = moveImages(original, [{ id: 'node', type: 'position', position, dragging: true }]);
    expect(moved.imageGraph.positions).toEqual({ node: position });
    expect(moved.imageGraph.nodes).toBe(original.imageGraph.nodes);
    expect(moved.workloads).toBe(original.workloads);
    expect(original.imageGraph.positions).toBeUndefined();
    // React Flow sends a final position event without coordinates on mouseup.
    expect(moveImages(moved, [{ id: 'node', type: 'position', dragging: false }])).toBe(moved);
    expect(moveImages(moved, [{ id: 'missing', position }])).toBe(moved);
    const nudged = moveImages(moved, [{ id: 'node', position: { x: -32.5, y: 242.25 }, dragging: false }]);
    expect(nudged.imageGraph.positions.node.x).toBe(-32.5);
  });

  it('preserves placement when importing images and removes only the deleted card’s coordinates', () => {
    const position = { x: 241, y: -50 };
    const document = moveImages(project(), [{ id: 'base', position }, { id: 'python', position }]);
    let id = 0;
    const imported = addCurrent(document, 'dev', catalog, () => `added-${id++}`);
    expect(imported.imageGraph.positions).toEqual({ base: position, python: position });
    expect(removeNode(imported, 'python').imageGraph.positions).toEqual({ base: position });
    expect(document.imageGraph.positions.python).toEqual(position);
  });

  it('avoids tag collisions when adding current configurations repeatedly', () => {
    expect(nextTag([{ tag: 'app:latest' }], 'app')).toBe('app-2:latest');
    expect(nextTag([{ tag: 'app' }, { tag: 'app-2:latest' }], 'app')).toBe('app-3:latest');
  });

  it('applies the global default only to an unselected existing DEV image', () => {
    const document = project();
    document.workloads.build.image = { ...image(), source: 'existing', reference: '' };
    expect(() => addCurrent(document, 'build', catalog, () => 'new', 'global-dev:latest')).toThrow(/Choose an image/);
    document.workloads.dev.image = { ...image(), source: 'existing', reference: '' };
    expect(addCurrent(document, 'dev', catalog, () => 'new', 'global-dev:latest').imageGraph.nodes.at(-1).tag).toBe('global-dev:latest');
  });
});
