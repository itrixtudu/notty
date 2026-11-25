import { describe, expect, it } from 'vitest';

import { createSampleSemanticGraph } from '../policy-review/semanticGraph';
import { resolveAllowProposalSelection } from '../policy-review/proposalDerivation';
import { networkChoiceAcceptanceConflict } from '../policy-review/networkChoice';
import {
    createPolicyReviewState,
    findSelectedRecords,
    policyReviewReducer,
} from '../policy-review/reviewStore';

const reduce = (state, action) => policyReviewReducer(state, action);

describe('policy review record selection', () => {
    it('tracks a primary inspector record and an ordered generic selection', () => {
        const graph = createSampleSemanticGraph();
        const node = graph.nodes[0];
        const observation = graph.observations[0];
        let state = createPolicyReviewState(graph);

        state = reduce(state, {
            type: 'SELECT_RECORD',
            record: { type: 'observation', id: observation.id },
        });
        state = reduce(state, {
            type: 'SELECT_RECORD',
            record: { type: 'node', id: node.id },
            toggle: true,
        });

        expect(state.selected).toEqual({ type: 'node', id: node.id });
        expect(state.selectedRecords).toEqual([
            { type: 'node', id: node.id },
            { type: 'observation', id: observation.id },
        ]);
        expect(findSelectedRecords(state).map(entry => entry.record.id)).toEqual([
            node.id,
            observation.id,
        ]);

        state = reduce(state, {
            type: 'SELECT_RECORD',
            record: { type: 'node', id: node.id },
            toggle: true,
        });
        expect(state.selected).toEqual({ type: 'observation', id: observation.id });
        expect(state.selectedRecords).toEqual([
            { type: 'observation', id: observation.id },
        ]);
    });

    it('supports proposal toggle and anchored range selection', () => {
        const graph = createSampleSemanticGraph();
        const [first, second] = graph.proposals;
        let state = createPolicyReviewState(graph);

        state = reduce(state, { type: 'SELECT_PROPOSAL', proposalId: first.id });
        state = reduce(state, {
            type: 'SELECT_PROPOSAL',
            proposalId: second.id,
            range: true,
        });

        expect(state.selected).toEqual({ type: 'proposal', id: second.id });
        expect(state.selectedProposalIds).toEqual([first.id, second.id]);
        expect(state.selectedRecords).toEqual([
            { type: 'proposal', id: first.id },
            { type: 'proposal', id: second.id },
        ]);
        expect(state.proposalSelectionAnchor).toBe(first.id);

        state = reduce(state, {
            type: 'SELECT_PROPOSAL',
            proposalId: first.id,
            toggle: true,
        });
        expect(state.selectedProposalIds).toEqual([second.id]);
    });

    it('select-all, clear, and graph replacement keep selection view-only', () => {
        const graph = createSampleSemanticGraph();
        const initial = createPolicyReviewState(graph);
        const selected = reduce(initial, { type: 'SELECT_ALL_PROPOSALS' });

        expect(selected.graph).toBe(graph);
        expect(selected.decisions).toBe(initial.decisions);
        expect(selected.timeline).toBe(initial.timeline);
        expect(selected.selectedProposalIds).toEqual(graph.proposals.map(proposal => proposal.id));

        const cleared = reduce(selected, { type: 'SELECT', selected: null });
        expect(cleared).toMatchObject({
            selected: null,
            selectedRecords: [],
            selectedProposalIds: [],
            proposalSelectionAnchor: null,
        });

        const unknown = reduce(cleared, {
            type: 'SELECT_RECORD',
            record: { type: 'observation', id: 'observation:missing' },
            toggle: true,
        });
        expect(unknown).toBe(cleared);

        const replaced = reduce(selected, {
            type: 'LOAD_GRAPH',
            graph: createSampleSemanticGraph(),
            sourceLabel: 'replacement',
        });
        expect(replaced.selectedRecords).toEqual([]);
        expect(replaced.selectedProposalIds).toEqual([]);
    });
});

describe('bulk proposal disposition', () => {
    it('accepts an exact allow proposal selected through its telemetry edge', () => {
        const graph = createSampleSemanticGraph();
        const proposal = graph.proposals[0];
        let state = createPolicyReviewState(graph);

        state = reduce(state, {
            type: 'SELECT_RECORD',
            record: { type: 'observation', id: proposal.observationRefs[0] },
        });
        const resolution = resolveAllowProposalSelection(graph, state.selectedRecords);
        expect(resolution.allowProposalIds).toEqual([proposal.id]);
        expect(resolution.unsupportedSelections).toEqual([]);

        const reviewed = reduce(state, {
            type: 'SET_BULK_PROPOSAL_DECISION',
            proposalIds: resolution.allowProposalIds,
            disposition: 'accept',
            rationale: 'The exact observed endpoint and transport are required.',
        });
        expect(reviewed.graph).toBe(graph);
        expect(reviewed.decisions[proposal.id]).toMatchObject({
            disposition: 'accept',
            rationale: 'The exact observed endpoint and transport are required.',
        });
    });

    it('requires a bounded rationale and applies one decision without changing the graph', () => {
        const graph = createSampleSemanticGraph();
        const initial = createPolicyReviewState(graph);
        const proposalIds = graph.proposals.map(proposal => proposal.id);

        expect(reduce(initial, {
            type: 'SET_BULK_PROPOSAL_DECISION',
            proposalIds,
            disposition: 'accept',
            rationale: '   ',
        })).toBe(initial);
        expect(reduce(initial, {
            type: 'SET_BULK_PROPOSAL_DECISION',
            proposalIds,
            disposition: 'invented',
            rationale: 'reviewed',
        })).toBe(initial);

        const reviewed = reduce(initial, {
            type: 'SET_BULK_PROPOSAL_DECISION',
            proposalIds: [...proposalIds].reverse(),
            disposition: 'accept',
            rationale: '  Exact captured behavior is approved.  ',
        });

        expect(reviewed.graph).toBe(graph);
        proposalIds.forEach(proposalId => {
            expect(reviewed.decisions[proposalId]).toMatchObject({
                disposition: 'accept',
                rationale: 'Exact captured behavior is approved.',
            });
        });
    });

    it('can bulk reject or return selected proposals to needs-review', () => {
        const graph = createSampleSemanticGraph();
        const proposalIds = graph.proposals.map(proposal => proposal.id);
        let state = createPolicyReviewState(graph);

        state = reduce(state, {
            type: 'SET_BULK_PROPOSAL_DECISION',
            proposalIds,
            disposition: 'reject',
            rationale: 'Not required by this workload.',
        });
        expect(Object.values(state.decisions).every(decision => decision.disposition === 'reject')).toBe(true);

        state = reduce(state, {
            type: 'SET_BULK_PROPOSAL_DECISION',
            proposalIds,
            disposition: 'needs-review',
            rationale: 'Escalate to the network owner.',
        });
        expect(Object.values(state.decisions).every(decision => (
            decision.disposition === 'needs-review'
            && decision.rationale === 'Escalate to the network owner.'
        ))).toBe(true);
    });
});

describe('network endpoint select all', () => {
    it('selects network proposals only without changing decisions and permits exceptions', () => {
        const graph = createSampleSemanticGraph();
        const original = createPolicyReviewState(graph);
        const network = graph.proposals.filter(proposal => proposal.intent?.domain === 'network').map(proposal => proposal.id);
        expect(network.length).toBeGreaterThan(0);
        const selected = reduce(original, { type: 'SELECT_ALL_NETWORK_PROPOSALS' });
        expect(new Set(selected.selectedProposalIds)).toEqual(new Set(network));
        expect(selected.decisions).toEqual(original.decisions);
        const excepted = reduce(selected, { type: 'SELECT_PROPOSAL', proposalId: network[0], toggle: true });
        expect(excepted.selectedProposalIds).not.toContain(network[0]);
        expect(excepted.decisions).toEqual(original.decisions);
        const allowed = reduce(excepted, { type: 'SET_BULK_PROPOSAL_DECISION',
            proposalIds: excepted.selectedProposalIds, disposition: 'accept', rationale: 'Required connections' });
        expect(allowed.decisions[network[0]]).toEqual(original.decisions[network[0]]);
        const cleared = reduce(allowed, { type: 'SELECT', selected: null });
        expect(cleared.selectedProposalIds).toEqual([]);
        expect(cleared.decisions).toEqual(allowed.decisions);
    });
});


describe('network addressing choice', () => {
    it('starts pending, allows several exact IPs, and rejects mixed bulk acceptance', () => {
        const graph = structuredClone(createSampleSemanticGraph());
        const original = graph.proposals[0];
        graph.proposals = [
            { ...original, id: 'proposal:dns', networkChoiceGroupId: 'network-choice:one', networkChoiceMode: 'managed-dns' },
            { ...original, id: 'proposal:ip1', networkChoiceGroupId: 'network-choice:one', networkChoiceMode: 'observed-ip' },
            { ...original, id: 'proposal:ip2', networkChoiceGroupId: 'network-choice:one', networkChoiceMode: 'observed-ip' },
        ];
        let state = createPolicyReviewState(graph);
        expect(Object.values(state.decisions).every(decision => decision.disposition === 'needs-review')).toBe(true);
        expect(networkChoiceAcceptanceConflict(graph.proposals, state.decisions, ['proposal:ip1', 'proposal:ip2'])).toBeNull();
        expect(networkChoiceAcceptanceConflict(graph.proposals, state.decisions, ['proposal:dns', 'proposal:ip1'])).toBe('network-choice:one');
        expect(reduce(state, { type: 'SET_BULK_PROPOSAL_DECISION',
            proposalIds: graph.proposals.map(proposal => proposal.id), disposition: 'accept', rationale: 'Reviewed.' })).toBe(state);
        state = reduce(state, { type: 'SELECT_NETWORK_MODE', groupId: 'network-choice:one', mode: 'observed-ip' });
        expect(state.decisions['proposal:dns'].disposition).toBe('reject');
        expect(state.decisions['proposal:ip1'].disposition).toBe('needs-review');
        state = reduce(state, { type: 'SET_BULK_PROPOSAL_DECISION', proposalIds: ['proposal:ip1', 'proposal:ip2'],
            disposition: 'accept', rationale: 'Both captured addresses are required.' });
        expect(state.decisions['proposal:ip1'].disposition).toBe('accept');
        expect(state.decisions['proposal:ip2'].disposition).toBe('accept');
        expect(networkChoiceAcceptanceConflict(graph.proposals, state.decisions, ['proposal:dns'])).toBe('network-choice:one');
        expect(reduce(state, { type: 'SET_DISPOSITION', proposalId: 'proposal:dns', disposition: 'accept' })).toBe(state);
        state = reduce(state, { type: 'SELECT_NETWORK_MODE', groupId: 'network-choice:one', mode: 'managed-dns' });
        expect(state.decisions['proposal:dns'].disposition).toBe('accept');
        expect(state.decisions['proposal:ip1'].disposition).toBe('reject');
        expect(state.decisions['proposal:ip2'].disposition).toBe('reject');
    });

    it('also rejects conflicting addressing modes through HTTP authority selection', () => {
        const graph = structuredClone(createSampleSemanticGraph());
        const original = graph.proposals[0];
        graph.proposals = [
            { ...original, id: 'proposal:dns', networkChoiceGroupId: 'network-choice:one', networkChoiceMode: 'managed-dns' },
            { ...original, id: 'proposal:ip', networkChoiceGroupId: 'network-choice:one', networkChoiceMode: 'observed-ip', authorityGroupId: 'http-authority:one' },
        ];
        let state = createPolicyReviewState(graph);
        state = reduce(state, { type: 'SELECT_NETWORK_MODE', groupId: 'network-choice:one', mode: 'managed-dns' });
        expect(state.decisions['proposal:dns'].disposition).toBe('accept');
        expect(reduce(state, { type: 'SELECT_AUTHORITY_VARIANT', proposalId: 'proposal:ip' })).toBe(state);
        expect(reduce(state, { type: 'SET_DISPOSITION', proposalId: 'proposal:ip', disposition: 'accept' })).toBe(state);
    });
});
