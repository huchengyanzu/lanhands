// Run with node --test tests/web_api.mjs (Node 22.7+).
import test from 'node:test';
import assert from 'node:assert/strict';
import { api, auth } from '../web/api.js';

const values = new Map();
globalThis.sessionStorage = {
  getItem: k => values.get(k),
  setItem: (k, v) => values.set(k, v),
  removeItem: k => values.delete(k),
};

test('JSON and CSV downloads both preserve the original bytes', async () => {
  auth.token = 'test-only';
  for (const [format, type, data] of [
    ['csv', 'text/csv', 'id,op\r\n1,读取\r\n'],
    ['json', 'application/json', '[{"eventId":1,"op":"读取"}]\n'],
  ]) {
    globalThis.fetch = async (path, opts) => {
      assert.equal(path, '/admin/audit/export?format=' + format);
      assert.equal(opts.headers.Authorization, 'Bearer test-only');
      return new Response(data, { headers: { 'content-type': type + '; charset=utf-8' } });
    };
    const { blob, isCsv } = await api.auditExport({ format });
    assert.equal(await blob.text(), data);
    assert.equal(isCsv, format === 'csv');
  }
});

test('initial snapshot and tail omit cursors, subsequent requests include them', async () => {
  const paths = [];
  globalThis.fetch = async path => {
    paths.push(path);
    return Response.json({ ok: true });
  };
  assert.deepEqual(await api.snapshot(null), { ok: true });
  await api.snapshot(0);
  await api.taskOutput('a/b', null);
  await api.taskOutput('a/b', 3);
  await api.listTasks({ state: 'completed,failed,cancelled,interrupted', cursor: '123:abc' });
  assert.deepEqual(paths, [
    '/admin/snapshot',
    '/admin/snapshot?since=0',
    '/admin/tasks/a%2Fb/output?tail=2000',
    '/admin/tasks/a%2Fb/output?sinceSeq=3&tail=2000',
    '/admin/tasks?state=completed%2Cfailed%2Ccancelled%2Cinterrupted&cursor=123%3Aabc',
  ]);
});

test('login returns a decoded session without sending a previous token', async () => {
  auth.token = 'previous-session';
  globalThis.fetch = async (path, opts) => {
    assert.equal(path, '/admin/login');
    assert.equal(opts.headers.Authorization, undefined);
    assert.deepEqual(JSON.parse(opts.body), { password: 'test' });
    return Response.json({ token: 'one-test-session' });
  };
  assert.deepEqual(await api.login('test'), { token: 'one-test-session' });
});
