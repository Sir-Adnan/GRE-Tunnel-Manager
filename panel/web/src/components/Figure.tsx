/** "41.6 Mbps" or "53 ms" with a quiet unit, so the figure reads first. */
export function Figure({ children }: { children: string }) {
  const [figure, ...unit] = children.split(" ");
  return (
    <bdi dir="ltr">
      {figure}
      {unit.length > 0 && <small> {unit.join(" ")}</small>}
    </bdi>
  );
}
