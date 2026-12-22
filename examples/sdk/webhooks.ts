// Receives webhooks from a DepCheck server and checks their signature.
// Usage: DEPCHECK_WEBHOOK_SECRET=... node webhooks.ts
import { createServer } from 'node:http';
import { text } from 'node:stream/consumers';
import { SIGNATURE_HEADER, verifyWebhook } from '@depcheck/sdk';

const secret = process.env.DEPCHECK_WEBHOOK_SECRET;
if (!secret) throw new Error('Set DEPCHECK_WEBHOOK_SECRET to the secret shown on creation');

const server = createServer(async (request, response) => {
  // The signature covers the raw body, so verify before parsing.
  const body = await text(request);
  const signature = request.headers[SIGNATURE_HEADER];
  if (typeof signature !== 'string' || !verifyWebhook(body, signature, secret)) {
    response.writeHead(401).end();
    return;
  }
  // Answer first: slow receivers are retried.
  response.writeHead(204).end();
  const event = JSON.parse(body);
  console.log(event);
});
server.listen(Number(process.env.PORT ?? 8787), () => {
  console.log('Listening for webhooks');
});
