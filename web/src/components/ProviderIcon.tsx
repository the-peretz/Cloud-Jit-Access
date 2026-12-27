import type { Provider } from "../api/types";

/**
 * Inline SVG only — the app ships no external assets and makes no asset
 * requests (no CDN, no `<img src>`, no remote URL). Unknown providers degrade
 * to an initial-letter badge rather than a broken image, so a provider added
 * server-side never breaks a table that renders it.
 */
const ICONS: Record<string, { label: string; d: string; fill: string }> = {
  // Simple geometric markers keep the catalog independent of vendor artwork.
  aws: { label: "AWS", fill: "#e78b00", d: "M12 2 23 21H1Z" },
  tencent: { label: "Tencent Cloud", fill: "#4088ff", d: "M12 1 23 12 12 23 1 12Z" },
  alicloud: { label: "Alibaba Cloud", fill: "#ed6624", d: "M2 4H10V20H2ZM14 4H22V20H14Z" },
  oci: { label: "Oracle Cloud", fill: "#d95342", d: "M7 2H17L22 7V17L17 22H7L2 17V7Z" },
  github: { label: "GitHub", fill: "currentColor", d: "M3 3H10V10H3ZM14 3H21V10H14ZM3 14H10V21H3ZM14 14H21V21H14Z" },
};

const FAMILY_BY_ID: Record<string, string> = { aws: "aws", "aws-gov": "aws", "aws-cn": "aws" };
const PARTITION_TAGS: Record<string, string> = { "aws-gov": "Gov", "aws-cn": "CN" };

export function ProviderIcon({ provider, size = 16 }: { provider: Provider; size?: number }) {
  const icon = ICONS[provider] ?? ICONS[FAMILY_BY_ID[provider]];

  if (!icon) {
    return (
      <span
        role="img"
        aria-label={`${String(provider)} provider`}
        className="inline-flex size-[22px] items-center justify-center rounded-md border border-border-subtle bg-surface-raised text-[10px] font-semibold text-ink-muted"
      >
        {String(provider).charAt(0).toUpperCase()}
      </span>
    );
  }

  return (
    <span className="relative inline-flex size-[22px] items-center justify-center rounded-md border border-border-subtle bg-surface-raised">
      <svg
        role="img"
        aria-label={icon.label}
        width={size}
        height={size}
        viewBox="0 0 24 24"
        className="inline-block shrink-0"
      >
        <path d={icon.d} fill={icon.fill} />
      </svg>
      {PARTITION_TAGS[provider] && (
        <span className="absolute -right-2 -top-1 rounded bg-surface-raised px-0.5 text-[7px] font-semibold leading-none">
          {PARTITION_TAGS[provider]}
        </span>
      )}
    </span>
  );
}
