export function Logo({ height = 30 }: { height?: number }) {
  return (
    <span className="block text-lg font-bold tracking-tight text-ink" style={{ lineHeight: height + "px" }}>
      Cloud JIT Access
    </span>
  );
}
