import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildTopology } from '../src/lib/topology.ts'

// React Flow draws a default node 150px wide; a one-line label makes it
// about 38px high, a two-line one about 52px. Positions are the top-left
// corner, so two boxes overlap when both offsets are under the box size.
const BOX_W = 150
const BOX_H = 52

function overlaps(nodes) {
  const hits = []
  for (let i = 0; i < nodes.length; i++) {
    for (let j = i + 1; j < nodes.length; j++) {
      const dx = Math.abs(nodes[i].position.x - nodes[j].position.x)
      const dy = Math.abs(nodes[i].position.y - nodes[j].position.y)
      if (dx < BOX_W && dy < BOX_H) hits.push(`${nodes[i].id} x ${nodes[j].id}`)
    }
  }
  return hits
}

function layout(peerCounts) {
  const networks = peerCounts.map((_, i) => ({ id: `n${i}`, name: `Net ${i}` }))
  const peers = {}
  peerCounts.forEach((count, i) => {
    peers[`n${i}`] = Array.from({ length: count }, (_, j) => ({
      id: `n${i}p${j}`,
      name: `peer ${j}`,
      status: 'online',
    }))
  })
  return buildTopology(networks, peers, undefined)
}

test('no two boxes overlap: one network with 7 devices', () => {
  assert.deepEqual(overlaps(layout([7]).nodes), [])
})

test('no two boxes overlap: the demo layout (Office with 7, two smaller networks)', () => {
  assert.deepEqual(overlaps(layout([7, 2, 1]).nodes), [])
})

test('no two boxes overlap for 1-12 networks with 0-40 devices each', () => {
  for (let nets = 1; nets <= 12; nets++) {
    for (const count of [0, 1, 2, 3, 5, 7, 10, 16, 25, 40]) {
      const counts = Array.from({ length: nets }, (_, i) => (i === 0 ? count : (count * i) % 9))
      const hits = overlaps(layout(counts).nodes)
      assert.deepEqual(hits, [], `${nets} networks, counts ${counts.join('/')}`)
    }
  }
})

test('a small map stays compact: two networks with a few devices', () => {
  const xs = layout([2, 1]).nodes.map((n) => Math.abs(n.position.x) + Math.abs(n.position.y))
  assert.ok(Math.max(...xs) < 900, `furthest node at ${Math.max(...xs)}`)
})
