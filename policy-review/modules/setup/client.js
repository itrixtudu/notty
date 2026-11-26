export const runningJob = job => ['queued', 'starting', 'running', 'stopping'].includes(job?.status);

export async function setupRequest(path, options = {}) {
  const response = await fetch(`/api/setup${path}`, {
    credentials: 'same-origin',
    cache: 'no-store',
    redirect: 'error',
    ...options,
    headers: {
      Accept: 'application/json',
      'X-Nosh-Setup': '1',
      ...(options.body === undefined ? {} : { 'Content-Type': 'application/json' }),
      ...options.headers,
    },
    ...(options.body === undefined ? {} : { body: JSON.stringify(options.body) }),
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(payload.error?.message || payload.error || payload.message || `Setup returned HTTP ${response.status}`);
    error.status = response.status;
    error.details = payload;
    throw error;
  }
  return payload;
}

export function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

