export function mixedNetworkChoice(proposals, decisions) {
    const modes = new Map();
    for (const proposal of proposals) {
        if (!proposal.networkChoiceGroupId || decisions[proposal.id]?.disposition !== 'accept') continue;
        const prior = modes.get(proposal.networkChoiceGroupId);
        if (prior && prior !== proposal.networkChoiceMode) return proposal.networkChoiceGroupId;
        modes.set(proposal.networkChoiceGroupId, proposal.networkChoiceMode);
    }
    return null;
}

export function networkChoiceAcceptanceConflict(proposals, decisions, proposalIds) {
    return mixedNetworkChoice(proposals, {
        ...decisions,
        ...Object.fromEntries(proposalIds.map(id => [id, { disposition: 'accept' }])),
    });
}

export function selectedNetworkMode(proposals, decisions, groupId) {
    const group = proposals.filter(proposal => proposal.networkChoiceGroupId === groupId);
    const accepted = group.find(proposal => decisions[proposal.id]?.disposition === 'accept');
    if (accepted) return accepted.networkChoiceMode;
    const dns = group.filter(proposal => proposal.networkChoiceMode === 'managed-dns');
    return dns.length && dns.every(proposal => decisions[proposal.id]?.disposition === 'reject')
        && group.some(proposal => proposal.networkChoiceMode === 'observed-ip'
            && decisions[proposal.id]?.disposition === 'needs-review') ? 'observed-ip' : '';
}
