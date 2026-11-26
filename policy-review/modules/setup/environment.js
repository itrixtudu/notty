export const phaseNames = { dev: 'Development', build: 'Build', run: 'Runtime' };

export function enforcementLabel(mode) {
  return { unmanaged: 'Unenforced', enforce: 'Network enforcement requested', observe: 'Observe configured', audit: 'Audit configured' }[mode] || 'Unknown policy setting';
}

export function actionLabel(action, phase) {
  if (action === 'build') return phase === 'build' ? 'Run BUILD' : 'Compose';
  const labels = {
    compose: 'Compose',
    'compose-image': 'Compose image chain',
    start: 'Run',
    profile: 'Profile',
    'adopt-source': 'Adopt this source',
    refresh: 'Refresh host status',
    signing: 'Prepare signing',
    review: 'Open network review',
    activate: 'Verify and activate network policy',
    'tools-review': 'Review agent activity',
    'tools-check': 'Check filesystem policy',
    'tools-apply': 'Apply filesystem policy',
    'tools-status': 'Filesystem policy status',
    'settings-export': 'Export environment configuration',
    'settings-import': 'Import environment configuration',
    export: 'Export verification snapshot',
    ci: 'Run saved BUILD',
    'policies-import': 'Import network rules',
    'policies-export': 'Export network rule library',
    'policies-attach': `Include in ${phase?.toUpperCase() || 'environment'} review`,
    'policies-detach': `Remove from ${phase?.toUpperCase() || 'environment'} review`,
    'policies-compose': 'Combine network rules for review',
    'policies-mcp': 'Save MCP rules for review',
    transfer: 'Transfer configuration or policies',
    'host-action': 'Host action',
  };
  return labels[action] || 'Action';
}

export function profileUnavailable(phase, environment, kind) {
  if (kind === 'tools') return phase === 'dev' ? '' : 'Agent history is available only for DEV.';
  if (environment.mode === 'enforce') return 'Profiling with enforcement is not currently implemented.';
  if (phase === 'build') {
    if (environment.containerImage?.enabled) return 'Profiling a container image archive is not currently implemented.';
    if (kind === 'exec') return 'BUILD executable profiling is not currently implemented.';
    if (!environment.command?.length && environment.image?.source === 'existing') return 'Configure a BUILD command to profile this existing image.';
    if (!environment.command?.length && environment.image?.source === 'managed') return 'Compose the image chain, then configure a BUILD command to profile.';
    if (!environment.command?.length && environment.policyInputs?.length) return 'Image-only BUILD profiling with reusable network rules is not currently implemented.';
  }
  return '';
}

export function companionServices(environment, graph) {
  if (environment.image?.source !== 'managed') return (environment.image?.features || []).filter(name => ['collab', 'notty-mcp'].includes(name));
  const nodes = new Map((graph?.nodes || []).map(node => [node.id, node]));
  const seen = new Set();
  const services = new Set();
  let node = nodes.get(environment.image.nodeId);
  while (node && !seen.has(node.id)) {
    seen.add(node.id);
    if (node.kind === 'feature' && ['collab', 'notty-mcp'].includes(node.feature)) services.add(node.feature);
    if (node.kind === 'recipe' && node.target === 'service') { services.add('collab'); services.add('notty-mcp'); }
    node = nodes.get(node.parentId);
  }
  return [...services];
}

export function hostAccessUnavailable(environment, graph) {
  return companionServices(environment, graph).length
    ? 'Companion services cannot use X11, Host IPC, or DRI. Disable host access or select an image without companion services.' : '';
}

export function environmentAvailability(phase, environment, kind = 'net', graph) {
  const hostConflict = ['x11', 'hostIpc', 'dri'].some(key => environment[key]) ? hostAccessUnavailable(environment, graph) : '';
  return {
    network: phase === 'build' ? 'Not currently implemented.' : '',
    tools: 'Not currently implemented.',
    compose: environment.image?.source === 'existing' ? 'This image is already supplied.' : '',
    run: hostConflict || (phase === 'build' && !environment.command?.length && !environment.containerImage?.enabled
      ? 'Configure a BUILD command or archive output, or use Compose to prepare the image.' : ''),
    profile: hostConflict || profileUnavailable(phase, environment, kind),
  };
}

export function profileRequestOptions(phase, kind, duration) {
  return { kind, ...(phase !== 'build' && kind !== 'tools' && duration ? { duration: Number(duration) } : {}) };
}

export function setNetworkEnforcement(document, phase, enabled) {
  return { ...document, workloads: { ...document.workloads, [phase]: {
    ...document.workloads[phase], mode: enabled ? 'enforce' : 'unmanaged',
  } } };
}
