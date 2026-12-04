// Read-only checks against a live Exponential site (GET of its discovery addresses only; never a sign-in).
// Runs when EXPONENTIAL_CONTRACT_URL is set, e.g. EXPONENTIAL_CONTRACT_URL=https://www.example.com npm run test:contract
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { detectKernelPieces, discoverExponential, exponentialServer } from '../src/index.js';

const url = process.env['EXPONENTIAL_CONTRACT_URL'];

test('the site answers a discovery document, or none at all (6.0.15): either way the SDK finds its endpoints', { skip: !url }, async () => {
  const site = url ?? '';
  const { pieces, metadata } = await detectKernelPieces(site);
  const server = await discoverExponential(site);
  assert.equal(server.kind, 'exponential');
  if (metadata === undefined) {
    assert.equal(pieces.size, 0);
    assert.deepEqual(server, exponentialServer(site));
  } else {
    assert.ok(pieces.has('discovery'));
    assert.equal(new URL(metadata.issuer).origin, new URL(site).origin);
  }
  assert.match(server.tokenEndpoint, /^https:\/\//);
});
