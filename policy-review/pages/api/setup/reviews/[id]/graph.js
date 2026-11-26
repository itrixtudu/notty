import { withReviewContext, setupReviewContext } from '../../../../../modules/setup/reviewContext.js';
import { readSession, readSessionGraph } from '../../../../../modules/policy-review/sessionStorage.js';

export default async function graph(request, response) {
  response.setHeader('Cache-Control', 'no-store');
  response.setHeader('Content-Type', 'application/json');
  response.setHeader('X-Content-Type-Options', 'nosniff');
  if (request.method !== 'GET') return response.status(405).json({ error: 'Method not allowed' });
  try {
    if (request.query?.session && request.query.session !== request.query.id) throw new Error('Graph session mismatch');
    return await withReviewContext(request, async () => {
      if (setupReviewContext()?.kind !== 'network') throw new Error('Select a network review');
      const session = await readSession();
      return response.status(200).json(await readSessionGraph(session));
    });
  } catch (error) {
    return response.status(403).json({ error: error.code ? 'Review graph unavailable' : error.message });
  }
}
