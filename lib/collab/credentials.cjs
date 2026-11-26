'use strict';

const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { Readable } = require('node:stream');

let inheritedCredential;

function validateCredential(value) {
  if (!value || typeof value !== 'object' || !/^[A-Za-z0-9_-]{43}$/.test(value.token || '')) {
    throw new Error('A valid Collab credential is required');
  }
  const url = new URL(value.url || 'http://127.0.0.1:1337/mcp');
  if (url.protocol !== 'http:' || !['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname)
      || url.username || url.password || url.search || url.hash) throw new Error('Collab credential URL must be loopback HTTP');
  if (value.socketPath && (!path.isAbsolute(value.socketPath) || /[\0\r\n]/.test(value.socketPath))) {
    throw new Error('Invalid Collab socket path');
  }
  return { ...value, url: url.toString() };
}

function readCredentialFile(filename) {
  const fd = fs.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  try {
    const stat = fs.fstatSync(fd);
    // A root/service-owned read-only mounted file may be readable by the shared
    // workload group. It must never be writable by that group or by others.
    if (!stat.isFile() || stat.nlink !== 1 || stat.size > 16384 || (stat.mode & 0o027)) {
      throw new Error('Collab credential must be a private regular file');
    }
    return validateCredential(JSON.parse(fs.readFileSync(fd, 'utf8')));
  } finally { fs.closeSync(fd); }
}

function readServiceCredential(options = {}) {
  if (options.credential) return validateCredential(options.credential);
  if (inheritedCredential) return inheritedCredential;
  const value = process.env.NOTTY_COLLAB_CREDENTIAL_FD;
  if (value !== undefined) {
    delete process.env.NOTTY_COLLAB_CREDENTIAL_FD;
    if (!/^[3-9][0-9]*$/.test(value)) throw new Error('Invalid Collab credential descriptor');
    const fd = Number(value);
    try { inheritedCredential = validateCredential(JSON.parse(fs.readFileSync(fd, 'utf8'))); }
    finally { fs.closeSync(fd); }
    return inheritedCredential;
  }
  if (options.credentialFile) return readCredentialFile(options.credentialFile);
  throw new Error('Collab administrative credential was not supplied by the service supervisor');
}

function clientCredential(options = {}) {
  if (options.credential) return validateCredential(options.credential);
  const filename = options.credentialFile || options['credential-file'] || process.env.COLLAB_CREDENTIAL_FILE;
  if (!filename) throw new Error('Collab requires --credential-file or COLLAB_CREDENTIAL_FILE');
  return readCredentialFile(filename);
}

function credentialHeaders(credential, headers = {}) {
  const result = Object.fromEntries(new Headers(headers));
  result.authorization = `Bearer ${credential.token}`;
  return result;
}

function createCredentialFetch(credential) {
  const checked = validateCredential(credential);
  const origin = new URL(checked.url).origin;
  return async (input, init = {}) => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    if (url.origin !== origin) throw new Error('Refusing to send Collab capability to another origin');
    const body = ['GET', 'HEAD'].includes(request.method) ? null : Buffer.from(await request.arrayBuffer());
    return new Promise((resolve, reject) => {
      const outgoing = http.request(url, {
        socketPath: checked.socketPath,
        method: request.method,
        headers: credentialHeaders(checked, request.headers),
        signal: request.signal,
      }, response => {
        const headers = new Headers();
        for (const [name, values] of Object.entries(response.headers)) {
          for (const value of Array.isArray(values) ? values : values === undefined ? [] : [values]) headers.append(name, value);
        }
        resolve(new Response([101, 204, 205, 304].includes(response.statusCode) ? null : Readable.toWeb(response), {
          status: response.statusCode, statusText: response.statusMessage, headers,
        }));
      });
      outgoing.on('error', reject);
      outgoing.end(body);
    });
  };
}

module.exports = { validateCredential, readCredentialFile, readServiceCredential,
  clientCredential, credentialHeaders, createCredentialFetch };
