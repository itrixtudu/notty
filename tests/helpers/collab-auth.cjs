'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { createCapabilityStore } = require('../../lib/collab/capabilities.cjs');
const { createCredentialFetch } = require('../../lib/collab/credentials.cjs');

// Fixture authority exists only below the test's temporary directory.
function provision(root, workspace, baseUrl, options = {}) {
  const stateDir = path.join(root, 'service');
  const runtimeDir = path.join(root, 'client');
  const socketPath = path.join(root, 'sockets/mcp.sock');
  const store = createCapabilityStore({ stateDir: path.join(stateDir, 'collab'), workspaceRoot: workspace });
  const issued = store.issue({ label: 'operator', role: 'operator', ...options });
  const credential = { token: issued.token, principalId: issued.principal.id, url: `${baseUrl}/mcp`, socketPath };
  fs.mkdirSync(runtimeDir, { mode: 0o700 });
  const credentialFile = path.join(runtimeDir, 'fixture.json');
  fs.writeFileSync(credentialFile, JSON.stringify(credential), { mode: 0o600 });
  return {
    store, credential, credentialFile, stateDir, runtimeDir,
    fetch: createCredentialFetch(credential),
    env: {
      NOTTY_SERVICE_STATE_DIR: stateDir,
      NOTTY_CLIENT_RUNTIME_DIR: runtimeDir,
      NOTTY_COLLAB_SOCKET: socketPath,
      COLLAB_CREDENTIAL_FILE: credentialFile,
    },
  };
}

module.exports = { provision };
