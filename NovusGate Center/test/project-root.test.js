const test = require('node:test');
const assert = require('node:assert');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { resolveProjectRoot } = require('../lib/projectRoot');
const { createProjectArchive } = require('../lib/archive');

// A fake filesystem: the folders that exist.
const fakeExists = (dirs) => (p) => dirs.includes(p.replace(/\\/g, '/'));
const center = path.join(path.sep, 'repo', 'NovusGate Center');
const repo = path.resolve(center, '..').replace(/\\/g, '/');

test('in the container the mounted /project_root is used', () => {
  const exists = fakeExists(['/project_root/server', '/project_root/web', `${repo}/server`, `${repo}/web`]);
  assert.strictEqual(resolveProjectRoot(center, exists), '/project_root');
});

// `npm start` from a checkout: nothing is mounted, the Center sits inside the project.
test('without the mount the folder above the Center is used', () => {
  const exists = fakeExists([`${repo}/server`, `${repo}/web`]);
  assert.strictEqual(resolveProjectRoot(center, exists).replace(/\\/g, '/'), repo);
});

test('a /project_root without server/ and web/ is not taken', () => {
  const exists = fakeExists(['/project_root/server', `${repo}/server`, `${repo}/web`]);
  assert.strictEqual(resolveProjectRoot(center, exists).replace(/\\/g, '/'), repo);
});

test('with neither, /project_root stays so the archive error names it', () => {
  assert.strictEqual(resolveProjectRoot(center, fakeExists([])), '/project_root');
});

// A real archive from a small project: the archive path in the temp folder
// is absolute (C:\... on Windows), which GNU tar read as host:path.
test('the archive holds server/ and web/ without the excluded files', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'ng-root-'));
  for (const f of ['server/main.go', 'server/data/pg/PG_VERSION', 'server/.env', 'web/index.html', 'web/node_modules/x/a.js', 'other/skip.txt']) {
    fs.mkdirSync(path.dirname(path.join(root, f)), { recursive: true });
    fs.writeFileSync(path.join(root, f), 'x');
  }
  const archive = await createProjectArchive(root);
  try {
    const list = execFileSync('tar', ['-tzf', path.basename(archive)], { cwd: path.dirname(archive), encoding: 'utf8' })
      .split(/\r?\n/)
      .filter((l) => l && !l.endsWith('/'))
      .sort();
    assert.deepStrictEqual(list, ['server/main.go', 'web/index.html']);
  } finally {
    fs.rmSync(archive, { force: true });
    fs.rmSync(root, { recursive: true, force: true });
  }
});
