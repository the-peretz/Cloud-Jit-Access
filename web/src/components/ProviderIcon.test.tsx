// web/src/components/ProviderIcon.test.tsx
//
// The app ships no external assets and makes no asset requests: icons are
// inline SVG, and an unrecognised provider degrades to an initial-letter badge
// rather than a broken image. Both properties are asserted structurally here.
import { render, screen } from "@testing-library/react";
import { ProviderIcon } from "./ProviderIcon";
import type { Provider } from "../api/types";

const PROVIDERS: Provider[] = ["aws", "tencent", "alicloud", "github", "oci"];

describe("ProviderIcon", () => {
  it("uses the AWS mark and a Gov tag for aws-gov", () => {
    render(<ProviderIcon provider="aws-gov" />);
    expect(screen.getByRole("img", { name: "AWS" })).toBeInTheDocument();
    expect(screen.getByText("Gov")).toBeInTheDocument();
  });
  it("uses a branded Oracle Cloud icon for oci, not the letter badge", () => {
    render(<ProviderIcon provider="oci" />);
    expect(screen.getByRole("img", { name: "Oracle Cloud" })).toBeInTheDocument();
    expect(screen.queryByRole("img", { name: "oci provider" })).toBeNull();
  });
  it("gives the aws icon an accessible name", () => {
    render(<ProviderIcon provider="aws" />);
    expect(screen.getByRole("img", { name: /aws/i })).toBeInTheDocument();
  });

  it.each(PROVIDERS)("renders an inline <svg> for %s", (provider) => {
    const { container } = render(<ProviderIcon provider={provider} />);
    expect(container.querySelector("svg")).not.toBeNull();
  });

  it.each(PROVIDERS)("makes no external asset reference for %s", (provider) => {
    const { container } = render(<ProviderIcon provider={provider} />);
    expect(container.querySelector("img")).toBeNull();
    // No remote URL anywhere in the rendered markup — this is the structural
    // form of the no-CDN constraint a later guard test greps for.
    expect(container.innerHTML).not.toMatch(/http/i);
  });

  it("gives the github icon an accessible name", () => {
    // Task 23. The `it.each` sweeps above already cover github for the
    // inline-svg and no-external-asset properties; this pins the accessible
    // name specifically, matching the aws case.
    render(<ProviderIcon provider="github" />);
    expect(screen.getByRole("img", { name: /github/i })).toBeInTheDocument();
  });

  it("draws the github mark in currentColor so it survives both themes", () => {
    // Every OTHER provider is a coloured brand mark that reads on both
    // grounds. The GitHub mark is monochrome, so a fixed near-black hex would
    // be invisible against this console's dark theme -- the console is
    // theme-aware (console design import) and this is the one icon that must
    // follow the text colour instead of asserting its own.
    const { container } = render(<ProviderIcon provider="github" />);
    expect(container.querySelector("path")?.getAttribute("fill")).toBe("currentColor");
  });

  it("degrades an unknown provider to an initial-letter badge, not a broken image", () => {
    // A provider added server-side must never break a table that renders it.
    const { container } = render(<ProviderIcon provider={"gcp" as never} />);
    expect(screen.getByText("G")).toBeInTheDocument();
    expect(screen.getByRole("img", { name: /gcp/i })).toBeInTheDocument();
    expect(container.querySelector("svg")).toBeNull();
  });
});
