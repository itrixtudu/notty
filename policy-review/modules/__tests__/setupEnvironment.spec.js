import { describe, expect, it } from 'vitest';
import { actionLabel, enforcementLabel, environmentAvailability, profileRequestOptions, profileUnavailable, setNetworkEnforcement } from '../setup/environment';

const environment = (overrides = {}) => ({ mode: 'unmanaged', image: { source: 'recipe' }, command: [], ...overrides });

describe('environment actions and enforcement', () => {
  it('changes only the selected environment without changing reviewed policy or the saved snapshot', () => {
    const document = { revision: 12, workloads: {
      dev: environment({ policyInputs: [{ name: 'NOSH-DEV-AGENTS-NET', revision: 'v1' }], networkReview: { revision: 'review-1' } }),
      build: environment(), run: environment({ mode: 'enforce' }),
    } };
    const updated = setNetworkEnforcement(document, 'dev', true);
    expect(updated.workloads.dev.mode).toBe('enforce');
    expect(document.workloads.dev.mode).toBe('unmanaged');
    expect(updated.workloads.run).toBe(document.workloads.run);
    expect(updated.workloads.build).toBe(document.workloads.build);
    expect(updated.workloads.dev.policyInputs).toEqual(document.workloads.dev.policyInputs);
    expect(updated.workloads.dev.networkReview).toEqual(document.workloads.dev.networkReview);
    expect(setNetworkEnforcement(updated, 'dev', false)).toEqual(document);
  });

  it('distinguishes saved audit/observation and requested enforcement from live protection', () => {
    expect(enforcementLabel('unmanaged')).toBe('Unenforced');
    expect(enforcementLabel('enforce')).toBe('Network enforcement requested');
    for (const mode of ['observe', 'audit']) {
      expect(enforcementLabel(mode)).toContain('configured');
      const document = { workloads: { dev: environment({ mode }) } };
      expect(setNetworkEnforcement(document, 'dev', false).workloads.dev.mode).toBe('unmanaged');
      expect(document.workloads.dev.mode).toBe(mode);
    }
  });

  it('keeps Compose independent of the BUILD command and archive output', () => {
    expect(environmentAvailability('build', environment()).compose).toBe('');
    expect(environmentAvailability('build', environment()).run).toContain('Configure a BUILD command');
    for (const build of [environment({ command: ['zig', 'build'] }), environment({ containerImage: { enabled: true } })]) {
      expect(environmentAvailability('build', build).compose).toBe('');
      expect(environmentAvailability('build', build).run).toBe('');
    }
    const supplied = environment({ image: { source: 'existing' }, command: ['make'] });
    expect(environmentAvailability('build', supplied).compose).toBe('This image is already supplied.');
    expect(environmentAvailability('build', supplied).run).toBe('');
    expect(actionLabel('compose', 'build')).toBe('Compose');
    expect(actionLabel('build', 'build')).toBe('Run BUILD');
  });

  it('never offers unavailable executable or BUILD enforcement', () => {
    for (const phase of ['dev', 'build', 'run']) {
      const available = environmentAvailability(phase, environment());
      expect(available.tools).toBe('Not currently implemented.');
      expect(Boolean(available.network)).toBe(phase === 'build');
    }
  });

  it('blocks network/executable profiling under enforcement while retaining DEV history review', () => {
    for (const phase of ['dev', 'run']) {
      for (const kind of ['net', 'exec']) {
        expect(profileUnavailable(phase, environment({ mode: 'enforce' }), kind)).toBe('Profiling with enforcement is not currently implemented.');
        expect(profileUnavailable(phase, environment(), kind)).toBe('');
      }
    }
    expect(profileUnavailable('dev', environment({ mode: 'enforce' }), 'tools')).toBe('');
    expect(profileUnavailable('run', environment(), 'tools')).toContain('only for DEV');
  });

  it('checks BUILD profiling against command, image source, and archive settings', () => {
    expect(profileUnavailable('build', environment(), 'net')).toBe('');
    expect(profileUnavailable('build', environment(), 'exec')).toContain('not currently implemented');
    expect(profileUnavailable('build', environment(), 'tools')).toContain('only for DEV');
    expect(profileUnavailable('build', environment({ image: { source: 'existing' } }), 'net')).toContain('Configure a BUILD command');
    expect(profileUnavailable('build', environment({ image: { source: 'existing' }, command: ['make'] }), 'net')).toBe('');
    expect(profileUnavailable('build', environment({ containerImage: { enabled: true }, command: ['make'] }), 'net')).toContain('archive');
    expect(profileUnavailable('build', environment({ policyInputs: [{ name: 'NOSH-BUILD-NET' }] }), 'net')).toContain('with reusable network rules');
    expect(profileUnavailable('build', environment({ policyInputs: [{ name: 'NOSH-BUILD-NET' }], command: ['make'] }), 'net')).toBe('');
  });

  it('does not send a hidden runtime duration to BUILD or agent history after switching environments', () => {
    expect(profileRequestOptions('dev', 'net', '90')).toEqual({ kind: 'net', duration: 90 });
    expect(profileRequestOptions('run', 'exec', '90')).toEqual({ kind: 'exec', duration: 90 });
    expect(profileRequestOptions('build', 'net', '90')).toEqual({ kind: 'net' });
    expect(profileRequestOptions('dev', 'tools', '90')).toEqual({ kind: 'tools' });
    expect(profileRequestOptions('dev', 'net', '')).toEqual({ kind: 'net' });
  });
});
