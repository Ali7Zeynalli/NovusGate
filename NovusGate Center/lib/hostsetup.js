// ============ HOST SETUP ============
//
// What a server needs besides NovusGate itself: automatic security updates,
// time sync and the Docker log limit (scripts/host-setup.sh). The script
// ends with one line that says where each of them stands:
//
//   [STATE] updates=ok time=missing docker-logs=ok
//
// This module reads that line and checks the list of components a request
// asks for.

const { HOST_SETUP_COMPONENTS } = require('./scripts');

// ok: set up and verified. missing: not set up. waiting: the time service
// runs but the clock is not synchronized yet. na: cannot apply here (the
// clock of a container belongs to its host).
const STATES = ['ok', 'missing', 'waiting', 'na'];

// parseState returns { updates, time, 'docker-logs' } from the last [STATE]
// line of output, or null when there is none or it is incomplete.
function parseState(output) {
  const lines = String(output || '').split(/\r?\n/).filter((line) => line.startsWith('[STATE] '));
  if (lines.length === 0) return null;
  const state = {};
  for (const pair of lines[lines.length - 1].slice('[STATE] '.length).trim().split(/\s+/)) {
    const at = pair.indexOf('=');
    if (at < 1) return null;
    const name = pair.slice(0, at);
    const value = pair.slice(at + 1);
    if (!HOST_SETUP_COMPONENTS.includes(name) || !STATES.includes(value)) return null;
    state[name] = value;
  }
  return HOST_SETUP_COMPONENTS.every((name) => state[name]) ? state : null;
}

// componentsProblem says what is wrong with the components of an apply
// request; '' when the list is fine.
function componentsProblem(list) {
  if (!Array.isArray(list) || list.length === 0) return 'components must name at least one of: ' + HOST_SETUP_COMPONENTS.join(', ');
  for (const name of list) {
    if (typeof name !== 'string' || !HOST_SETUP_COMPONENTS.includes(name)) return 'unknown component; use: ' + HOST_SETUP_COMPONENTS.join(', ');
  }
  if (new Set(list).size !== list.length) return 'a component is named twice';
  return '';
}

module.exports = { STATES, parseState, componentsProblem };
