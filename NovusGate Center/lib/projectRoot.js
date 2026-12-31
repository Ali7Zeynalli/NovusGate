const fs = require('fs');
const path = require('path');

// The project folder Install and Update pack server/ and web/ from. In the
// container compose mounts it at /project_root. Run with `npm start` from a
// checkout, nothing is mounted and the Center sits inside the project, so
// the folder above it is the project. The first one that holds both server/
// and web/ is used; with neither, /project_root stays, so the archive error
// names the folder that is missing.
const MOUNTED_ROOT = '/project_root';

function resolveProjectRoot(centerDir, exists = fs.existsSync) {
  const candidates = [MOUNTED_ROOT, path.resolve(centerDir, '..')];
  const isProject = (dir) => exists(path.join(dir, 'server')) && exists(path.join(dir, 'web'));
  return candidates.find(isProject) ?? MOUNTED_ROOT;
}

module.exports = { MOUNTED_ROOT, resolveProjectRoot };
