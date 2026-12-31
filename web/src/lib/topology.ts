// Topology view: the hub (this server) in the middle, VPN networks around
// it, each network's peers around the network, and an arrow between two
// networks when the policy matrix lets traffic through. Kept free of imports
// so it runs under `node --experimental-strip-types` in web/tests.

export interface TopoNetwork {
  id: string
  name: string
}

export interface TopoPeer {
  id: string
  name: string
  status: string
}

// A row is null when the backend has none (Go nil map).
export type TopoCells = Record<string, Record<string, { verdict: string }> | null>

export interface TopoNode {
  id: string
  kind: 'hub' | 'network' | 'peer'
  label: string
  status?: string
  position: { x: number; y: number }
}

export interface TopoEdge {
  id: string
  source: string
  target: string
  kind: 'link' | 'policy'
  verdict?: string
}

// React Flow draws a default node 150px wide and about 38px high (52px when
// the label wraps to two lines); a position is the box's top-left corner.
// Two boxes whose corners are at least MIN_DIST apart cannot overlap,
// whatever the direction between them.
const BOX_W = 150
const BOX_H = 52
const GAP = 24
const MIN_DIST = Math.hypot(BOX_W + GAP, BOX_H + GAP)
const NETWORK_RADIUS = 280 // smallest distance from the hub to a network
const PEER_ARC = Math.PI * 0.9 // peers fan out over this angle, away from the hub

const round = (n: number) => Math.round(n)

interface PeerRing {
  radius: number
  size: number
}

// peerRings splits a network's peers into rings around it, MIN_DIST apart,
// each holding as many peers as fit on the arc with MIN_DIST between them.
function peerRings(count: number): PeerRing[] {
  const rings: PeerRing[] = []
  let left = count
  for (let i = 1; left > 0; i++) {
    const radius = i * MIN_DIST
    const step = 2 * Math.asin(MIN_DIST / (2 * radius)) // angle for a MIN_DIST chord
    const size = Math.min(left, Math.floor(PEER_ARC / step) + 1)
    rings.push({ radius, size })
    left -= size
  }
  return rings
}

// networkRadius puts the networks far enough from the hub that any two of
// them, each with its peers inside a circle of its outer ring, stay MIN_DIST
// apart. Peers fan away from the hub, so they are never nearer to it than
// their network is.
function networkRadius(extents: number[]): number {
  const n = extents.length
  let radius = Math.max(NETWORK_RADIUS, MIN_DIST)
  for (let i = 0; i < n; i++) {
    for (let j = i + 1; j < n; j++) {
      const steps = Math.min(j - i, n - (j - i))
      const need = (extents[i] + extents[j] + MIN_DIST) / (2 * Math.sin((Math.PI * steps) / n))
      radius = Math.max(radius, need)
    }
  }
  return radius
}

export function buildTopology(
  networks: TopoNetwork[],
  peersByNetwork: Record<string, TopoPeer[]>,
  cells: TopoCells | undefined
): { nodes: TopoNode[]; edges: TopoEdge[] } {
  const nodes: TopoNode[] = [
    { id: 'hub', kind: 'hub', label: 'NovusGate', position: { x: 0, y: 0 } },
  ]
  const edges: TopoEdge[] = []
  const rings = networks.map((net) => peerRings((peersByNetwork[net.id] ?? []).length))
  const hubDistance = networkRadius(rings.map((r) => r[r.length - 1]?.radius ?? 0))
  networks.forEach((net, i) => {
    const angle = (2 * Math.PI * i) / Math.max(networks.length, 1) - Math.PI / 2
    const nx = hubDistance * Math.cos(angle)
    const ny = hubDistance * Math.sin(angle)
    const netId = `net:${net.id}`
    nodes.push({
      id: netId,
      kind: 'network',
      label: net.name,
      position: { x: round(nx), y: round(ny) },
    })
    edges.push({ id: `hub->${netId}`, source: 'hub', target: netId, kind: 'link' })
    const peers = peersByNetwork[net.id] ?? []
    let next = 0
    for (const ring of rings[i]) {
      for (let k = 0; k < ring.size; k++) {
        const p = peers[next++]
        // Spread the ring's peers over an arc centred on the direction away from the hub.
        const offset = ring.size === 1 ? 0 : (k / (ring.size - 1) - 0.5) * PEER_ARC
        const a = angle + offset
        const peerId = `peer:${p.id}`
        nodes.push({
          id: peerId,
          kind: 'peer',
          label: p.name,
          status: p.status,
          position: {
            x: round(nx + ring.radius * Math.cos(a)),
            y: round(ny + ring.radius * Math.sin(a)),
          },
        })
        edges.push({ id: `${netId}->${peerId}`, source: netId, target: peerId, kind: 'link' })
      }
    }
  })
  if (cells) {
    for (const from of networks) {
      for (const to of networks) {
        const verdict = cells[from.id]?.[to.id]?.verdict
        if (from.id === to.id || (verdict !== 'allow' && verdict !== 'partial')) continue
        edges.push({
          id: `policy:${from.id}->${to.id}`,
          source: `net:${from.id}`,
          target: `net:${to.id}`,
          kind: 'policy',
          verdict,
        })
      }
    }
  }
  return { nodes, edges }
}
