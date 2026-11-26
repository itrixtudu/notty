import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import { pathToFileURL } from 'node:url';

const appRoot = process.env.NOSH_MATRIX_APP_ROOT || '/app';
const { ed25519KeyId } = await import(pathToFileURL(`${appRoot}/lib/guard/review/signing.js`));
const { jcsCanonicalize, sha256Digest } = await import(pathToFileURL(`${appRoot}/lib/guard/review/jcs.js`));
const { validateGatewayTrustConfig } = await import(pathToFileURL(`${appRoot}/lib/guard/review/gateway-host.js`));

const [directory, root, service, audience] = process.argv.slice(2);
const leaf = JSON.parse(await fs.readFile(`${directory}/projected/leaf-bundle.json`));
const context = JSON.parse(await fs.readFile(`${directory}/context.json`));
const key = async role => {
  const publicKeyPem = await fs.readFile(`${directory}/${role}/public.pem`, 'utf8');
  return { keyId: ed25519KeyId(publicKeyPem), publicKeyPem };
};
const trust = validateGatewayTrustConfig({
  apiVersion: 'notty.dev/v1alpha1', kind: 'NoshGatewayTrustConfig', schemaVersion: 1,
  audience, target: 'gateway-iptables',
  targetBindingDigest: sha256Digest(jcsCanonicalize(context)),
  targetContextDigest: leaf.targetContextDigest, capabilityDigest: leaf.capabilityDigest,
  activeGrantSetDigest: `sha256:${crypto.randomBytes(32).toString('hex')}`,
  reviewKeys: [await key('review-key')], deploymentKeys: [await key('deployment-key')],
  commands: { conntrack: '/usr/sbin/conntrack', dnsmasq: '/usr/sbin/dnsmasq',
    ipset: '/usr/sbin/ipset', iptables: '/usr/sbin/iptables-nft',
    iptablesRestore: '/usr/sbin/iptables-nft-restore', iptablesSave: '/usr/sbin/iptables-nft-save',
    systemctl: '/usr/bin/systemctl' },
  paths: { dnsmasqConfig: `${root}/dnsmasq.conf`, ipsetRestoreConfig: `${root}/ipset.restore`,
    iptablesRestoreConfig: `${root}/iptables.restore`, stateDirectory: `${root}/state` },
  services: { dnsmasq: service },
});
await fs.writeFile(`${directory}/trust.json`, JSON.stringify(trust), { mode: 0o600, flag: 'wx' });
