// The sign-in page's background: a quiet map of tunnels. Decorative, drawn
// once, and moved only by CSS (a dash travels along each line), so it costs
// nothing to keep open. It speeds up while a sign-in is being checked.
const nodes = [
  [120, 170],
  [330, 90],
  [300, 420],
  [110, 640],
  [420, 700],
  [780, 690],
  [880, 420],
  [1090, 610],
  [1080, 210],
  [820, 110],
] as const;

/** Lines between nodes, each with its bend; they cross behind the card, where the map fades out. */
const lines = [
  [0, 1, -30],
  [0, 2, 40],
  [1, 9, -70],
  [2, 6, 60],
  [2, 3, -30],
  [3, 4, 50],
  [4, 5, 40],
  [5, 7, 50],
  [6, 8, -40],
  [6, 7, 30],
  [9, 8, -40],
  [2, 4, 30],
] as const;

export function LoginBackdrop({ busy }: { busy: boolean }) {
  return (
    <svg
      className="login-map"
      data-busy={busy || undefined}
      viewBox="0 0 1200 800"
      preserveAspectRatio="xMidYMid slice"
      aria-hidden
    >
      {lines.map(([from, to, bend], i) => {
        const [x1, y1] = nodes[from],
          [x2, y2] = nodes[to];
        const d = `M${x1} ${y1} Q${(x1 + x2) / 2} ${(y1 + y2) / 2 + bend} ${x2} ${y2}`;
        return (
          <g key={i}>
            <path className="login-map-line" d={d} />
            <path
              className="login-map-packet"
              d={d}
              pathLength={100}
              style={{ animationDelay: `${-i * 1.7}s` }}
              data-back={i % 3 === 2 || undefined}
            />
          </g>
        );
      })}
      {nodes.map(([x, y], i) => (
        <g key={i}>
          <circle className="login-map-halo" cx={x} cy={y} r={13} />
          <circle className="login-map-node" cx={x} cy={y} r={4} />
        </g>
      ))}
    </svg>
  );
}
