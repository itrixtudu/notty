import net from 'node:net';

import { assertStableId } from './ids.js';

// Network addressing choices are independent of HTTP/content assurance groups.
export function validateNetworkChoice(record, intent, path = '$') {
  const hasGroup = Object.hasOwn(record, 'networkChoiceGroupId');
  const hasMode = Object.hasOwn(record, 'networkChoiceMode');
  if (hasGroup !== hasMode) {
    throw new TypeError(`${path} networkChoiceGroupId and networkChoiceMode must be supplied together`);
  }
  if (!hasGroup) return;
  assertStableId(record.networkChoiceGroupId, `${path}.networkChoiceGroupId`);
  if (intent.domain !== 'network') {
    throw new TypeError(`${path} network choice requires network policy intent`);
  }
  if (record.networkChoiceMode === 'managed-dns') {
    if (intent.peer?.kind !== 'fqdn' || intent.peer.value.includes('*')) {
      throw new TypeError(`${path} managed DNS choice requires an exact hostname`);
    }
  } else if (record.networkChoiceMode === 'observed-ip') {
    const [address, prefix] = String(intent.peer?.value || '').split('/');
    const family = net.isIP(address);
    if (!['ipv4', 'ipv6', 'ipv4-cidr', 'ipv6-cidr'].includes(intent.peer?.kind)
        || !family || (prefix !== undefined && prefix !== (family === 4 ? '32' : '128'))) {
      throw new TypeError(`${path} observed IP choice requires an exact address`);
    }
  } else {
    throw new TypeError(`${path}.networkChoiceMode must be observed-ip or managed-dns`);
  }
}

export function assertNetworkChoiceSelections(proposals, label = 'selection') {
  const modes = new Map();
  for (const proposal of proposals) {
    if (!proposal.networkChoiceGroupId) continue;
    const prior = modes.get(proposal.networkChoiceGroupId);
    if (prior && prior !== proposal.networkChoiceMode) {
      throw new TypeError(`${label} accepts mixed DNS/IP modes for ${proposal.networkChoiceGroupId}`);
    }
    modes.set(proposal.networkChoiceGroupId, proposal.networkChoiceMode);
  }
}
