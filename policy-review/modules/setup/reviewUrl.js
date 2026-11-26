// Keep every request on the review session selected by the launcher.
export function reviewUrl(url) {
  if (typeof window === 'undefined') return url;
  const id = new URLSearchParams(window.location.search).get('session');
  if (!id) return url;
  const target = new URL(url, window.location.origin);
  target.searchParams.set('session', id);
  return target.pathname + target.search;
}
