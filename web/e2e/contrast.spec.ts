// web/e2e/contrast.spec.ts
//
// A REAL WCAG AA CONTRAST GATE, in a real browser.
//
// This exists because the jsdom a11y suite CANNOT check contrast: jsdom
// computes no colours and no layout, so `a11y.test.tsx` is structurally
// incapable of catching a token whose foreground disappears into its
// background. Every contrast claim about this restyle would otherwise be an
// argument from the brand guide rather than a measurement.
//
// It samples the type roles most at risk in a themed console — the
// eyebrow (small and bold, tinted with the brand blue), table headers, muted
// body copy, links, chips — resolves each element's effective background by
// walking up to the first non-transparent ancestor, and applies the WCAG 2.1
// large-text rule (>=24px, or >=18.66px when bold) before choosing the 3.0 or
// 4.5 threshold.
//
// Runs in BOTH themes: light was the failure case the console token set had to
// correct, since the mock's light override leaves the brand blue at #0080FF
// (~3.9:1 on white — fine for a marketing headline, not for 12px bold UI).
import { expect } from "@playwright/test";
import { test } from "./fixtures";

/** Relative luminance, per the WCAG 2.1 definition. */
function luminance([r, g, b]: number[]): number {
  const [rl, gl, bl] = [r, g, b].map((v) => {
    const s = v / 255;
    return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  });
  return 0.2126 * rl! + 0.7152 * gl! + 0.0722 * bl!;
}

function contrastRatio(fg: number[], bg: number[]): number {
  const [lighter, darker] = [luminance(fg), luminance(bg)].sort((a, b) => b - a);
  return (lighter! + 0.05) / (darker! + 0.05);
}

/** "rgb(16, 25, 33)" / "rgba(16, 25, 33, 0.1)" -> [16, 25, 33, alpha]. */
function parseRgba(value: string): [number, number, number, number] {
  const parts = (value.match(/[\d.]+/g) ?? ["0", "0", "0"]).map(Number);
  return [parts[0] ?? 0, parts[1] ?? 0, parts[2] ?? 0, parts[3] ?? 1];
}

const THEMES = ["dark", "light"] as const;

for (const theme of THEMES) {
  test(`WCAG AA contrast — ${theme}`, async ({ signedInAdmin: page }) => {
    await page.addInitScript((value) => {
      window.localStorage.setItem("cloud-access-theme", value);
    }, theme);
    await page.goto("/requests");
    await page.evaluate(() => document.fonts.ready);
    await page.waitForTimeout(400);

    const samples = await page.evaluate(() => {
      const collected: Array<{
        name: string;
        fg: string;
        bg: string;
        size: string;
        weight: string;
      }> = [];

      const add = (name: string, el: Element | null) => {
        if (!el) return;
        const style = getComputedStyle(el);

        // Composite every background from the element outward until the stack
        // is opaque. Stopping at the FIRST painted ancestor is wrong whenever
        // that layer is translucent — the status chips are exactly that case
        // (a 10%-alpha tint of their own tone), and treating the tint as if it
        // were opaque reports an impossible ~1:1 for text that is plainly
        // legible. What the eye sees is the tint composited over the panel.
        const layers: Array<[number, number, number, number]> = [];
        let node: Element | null = el;
        while (node) {
          const raw = getComputedStyle(node).backgroundColor;
          const parts = (raw.match(/[\d.]+/g) ?? []).map(Number);
          const alpha = parts.length >= 4 ? parts[3]! : 1;
          if (parts.length >= 3 && alpha > 0) {
            layers.push([parts[0]!, parts[1]!, parts[2]!, alpha]);
            if (alpha >= 1) break;
          }
          node = node.parentElement;
        }
        // Nothing opaque found (or nothing at all): fall back to the canvas.
        const base = getComputedStyle(document.body).backgroundColor;
        const baseParts = (base.match(/[\d.]+/g) ?? [255, 255, 255]).map(Number);
        let [r, g, b] = [baseParts[0] ?? 255, baseParts[1] ?? 255, baseParts[2] ?? 255];
        // Farthest layer first, then paint each nearer one over it.
        for (const [lr, lg, lb, la] of layers.reverse()) {
          r = lr * la + r * (1 - la);
          g = lg * la + g * (1 - la);
          b = lb * la + b * (1 - la);
        }

        collected.push({
          name,
          fg: style.color,
          bg: `rgb(${Math.round(r)}, ${Math.round(g)}, ${Math.round(b)})`,
          size: style.fontSize,
          weight: style.fontWeight,
        });
      };

      add("page eyebrow", document.querySelector("header div"));
      add("h1", document.querySelector("h1"));
      add("page description", document.querySelector("header p"));
      add("table header", document.querySelector("th"));
      add("filter label", document.querySelector("label"));
      add("request id link", document.querySelector("td a"));
      add("status chip", document.querySelector("[role=status]"));
      add("sidebar email", document.querySelector("nav + div p, aside p"));
      return collected;
    });

    expect(samples.length, "sampled no elements — the probe selectors went stale").toBeGreaterThan(
      5,
    );

    const failures: string[] = [];
    for (const sample of samples) {
      const [fr, fg, fb, fa] = parseRgba(sample.fg);
      const [br, bg, bb] = parseRgba(sample.bg);
      // Text colour can be translucent too (the sidebar's dim white is
      // rgba(255,255,255,0.72)); composite it over its own background so the
      // ratio reflects the rendered pixels rather than the declared colour.
      const foreground = [fr * fa + br * (1 - fa), fg * fa + bg * (1 - fa), fb * fa + bb * (1 - fa)];
      const ratio = contrastRatio(foreground, [br, bg, bb]);
      const px = parseFloat(sample.size);
      const bold = Number.parseInt(sample.weight, 10) >= 700;
      // WCAG 2.1 "large text": >=24px, or >=18.66px when bold.
      const isLarge = px >= 24 || (px >= 18.66 && bold);
      const required = isLarge ? 3.0 : 4.5;
      const line = `${sample.name}: ${ratio.toFixed(2)}:1 (needs ${required}) — ${sample.size}/${sample.weight} fg=${sample.fg} on ${sample.bg}`;
      console.log(`CONTRAST [${theme}] ${line}`);
      if (ratio < required) failures.push(line);
    }

    expect(failures, `WCAG AA contrast failures in ${theme}:\n${failures.join("\n")}`).toEqual([]);
  });
}
