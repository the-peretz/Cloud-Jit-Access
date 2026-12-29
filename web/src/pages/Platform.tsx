import { useState } from "react";
import { useMe } from "../api/ApiProvider";
import { PageHeader } from "../components/layout/PageHeader";
import { AccountSyncSection } from "../components/settings/AccountSyncSection";
import { useProviders } from "../hooks/useProviders";
import { buildDraft, features, providers, vendors, type Profile, type Vendor } from "../lib/platformConfig";

const panel = "rounded-xl border border-border-subtle bg-surface p-5 space-y-3";
const row = "flex items-center gap-2 font-medium";

export function PlatformPage() {
  const me = useMe();
  if (me.isError) return <p role="alert">Could not verify administrator access.</p>;
  if (!me.data?.is_admin || !["user", "oauth_user"].includes(me.data.actor_type)) return null;
  return <PlatformEditor accepting={me.data.sandbox?.accepting} />;
}

const steps = [
  ["Bootstrap", "Confirm the pilot account, private state and lock, DNS and immutable image. Keep intake closed."],
  ["Identity", "Check OIDC callbacks, secret references, Slack workspace and administrator sign-in."],
  ["Providers", "Select a provider below. Check its credentials and permissions separately in the operator shell."],
  ["Review", "Merge the draft into Terraform inputs. Review the full plan with a second operator before applying."],
  ["Verify", "Confirm health, catalog sync and approval with separate users. Verify expiry and removal at the provider."],
];

function FirstInstall({ valid, draft }: { valid: boolean; draft: string }) {
  const [progress, setProgress] = useState({ count: 0, draft });
  // Invalidate sign-off even if an edit is subsequently reverted.
  if (progress.draft !== draft) setProgress({ count: Math.min(2, progress.count), draft });
  return <section className={panel} aria-label="First install">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h2 className="text-lg font-bold">First install</h2>
      <span role="status" className="font-semibold text-accent">{progress.count} of {steps.length} confirmed</span>
    </div>
    <p className="text-ink-muted">Manual readiness checklist · Resets on reload. Checking a step runs no commands.</p>
    <ol className="divide-y divide-border-subtle">
      {steps.map(([name, detail], index) => (
        <li key={name}>
          <label className="flex items-start gap-3 py-3">
            <input type="checkbox" className="mt-1 size-4 shrink-0" checked={index < progress.count}
              disabled={index > progress.count || (index === 2 && !valid)}
              onChange={e => setProgress({ count: e.target.checked ? index + 1 : index, draft })} />
            <span className="grid gap-1 sm:grid-cols-[7rem_1fr]">
              <strong>{name}</strong><span className="text-ink-muted">{detail}</span>
            </span>
          </label>
        </li>
      ))}
    </ol>
    {!valid && <a href="#draft-providers" className="font-medium text-accent underline">Complete provider inputs to confirm step 3</a>}
  </section>;
}

function PlatformEditor({ accepting }: { accepting?: boolean }) {
  const live = useProviders();
  const [profile, setProfile] = useState<Profile>("conservative");
  const [overrides, setOverrides] = useState<Partial<Record<keyof typeof features, boolean>>>({});
  const [sync, setSync] = useState(false);
  const [selected, setSelected] = useState<Vendor[]>([]);
  const [inputs, setInputs] = useState<Record<string, string>>({});
  const { values, errors, azureTargets } = buildDraft(profile, selected, inputs, sync, overrides);
  const json = JSON.stringify(values, null, 2);

  return <>
    <PageHeader title="Platform" eyebrow="Administration"
      description="Check deployed access and prepare Terraform inputs offline. Keep credentials in your secret manager." />
    <div className="space-y-5 text-sm text-ink [overflow-wrap:anywhere]">
      <FirstInstall valid={selected.length > 0 && !errors.length} draft={JSON.stringify([profile, selected, inputs, sync, overrides])} />
      <section className={panel}>
        <h2 className="font-bold">Effective settings</h2>
        <p>Requestable providers · {live.data ? live.data.items.map(p => p.display_name).join(", ") || "None" :
          live.isError ? "Unavailable" : "Loading…"}</p>
        <p>Sandbox requests · {accepting === undefined ? "Unknown" : accepting ? "Open" : "Closed"}</p>
        <p className="text-ink-muted">Check other deployed flags in Terraform. Sync updates accounts and users across all enabled providers here.
          Tencent and Alibaba role catalogs refresh only when enabled in the deployment.</p>
        <AccountSyncSection confirmWrites />
      </section>
      <section className={panel}>
        <h2 className="font-bold">1 · Draft features</h2>
        <div className="flex flex-wrap gap-2">
          {(["conservative", "recommended"] as const).map(name =>
            <button key={name} aria-pressed={profile === name}
              className="rounded-lg border border-border-subtle px-3 py-2 aria-pressed:border-accent aria-pressed:text-accent"
              onClick={() => { setProfile(name); setOverrides({}); setSync(false); }}>
              {name === "recommended" ? "Recommended" : "Conservative"}
            </button>)}
        </div>
        {(Object.keys(features) as (keyof typeof features)[]).map(key =>
          <label key={key} className={row}><input type="checkbox" checked={values[key] === true}
            onChange={e => setOverrides({ ...overrides, [key]: e.target.checked })} />{features[key]}</label>)}
        <label className={row}><input type="checkbox" checked={sync} onChange={e => setSync(e.target.checked)} />
          Sync role catalogs for Tencent and Alibaba</label>
        {sync ? <p role="alert">Catalog sync writes both role maps. Check existing Terraform-managed mappings
          (role_config_ids and alicloud_access_config_ids) and transfer ownership before enabling sync.
          This draft excludes manual mappings.</p> :
          values.flag_sync_provider_role_catalogs === false &&
            <p role="status">Manual mappings disable catalog sync for both Tencent and Alibaba in this draft.</p>}
      </section>
      <section id="draft-providers" className={panel}>
        <h2 className="font-bold">2 · Draft providers</h2>
        <p className="text-ink-muted">Select providers to configure. Test live reads separately from a configured operator shell.</p>
        <div className="grid gap-3 lg:grid-cols-2">
          {vendors.map(id => {
            const provider = providers[id];
            const active = selected.includes(id);
            return <div key={id} className="min-w-0 space-y-3 rounded-lg border border-border-subtle p-4">
              <label className={row}><input type="checkbox" checked={active}
                onChange={() => setSelected(active ? selected.filter(v => v !== id) : [...selected, id])} />
                {provider.label}</label>
              {active && <>
                <p className="text-ink-muted">{provider.guide}</p>
                {provider.fields.map(([key, label, , destination]) =>
                  <label key={key} className="block">{label}
                    {key === "github_organizations" || key === "azure_tenants" ?
                      <textarea rows={6} autoComplete="off" spellCheck={false}
                        className="mt-1 block w-full rounded border border-border-subtle bg-surface-raised p-2 font-mono text-xs"
                        value={inputs[key] ?? ""} aria-invalid={errors.includes(label)}
                        onChange={e => setInputs({ ...inputs, [key]: e.target.value })} /> :
                    <input disabled={sync && destination === "mapping"} autoComplete="off" className="mt-1 block w-full rounded border border-border-subtle bg-surface-raised p-2"
                      value={inputs[key] ?? ""} aria-invalid={errors.includes(label)}
                      onChange={e => setInputs({ ...inputs, [key]: e.target.value })} />}
                  </label>)}
                {id !== "sandbox" && (id === "azure" ? azureTargets : [id]).map(target =>
                  <code className="block break-all text-xs" key={target}>
                    python -m scripts.platform_admin check --target {target === "github" ? "github:ORG_ID" : target + ":DEPLOYMENT_ACCOUNT"}
                  </code>)}
              </>}
            </div>;
          })}
        </div>
      </section>
      <section className={panel}>
        <h2 className="font-bold">3 · Review Terraform draft</h2>
        <p>Offline format check only. Merge into your reviewed variables before planning. Lists and maps replace existing values.
          Supply prerequisites separately and inspect the plan before applying.</p>
        {errors.length ? <p role="alert">Complete or correct {errors.join(", ")}.</p> : <>
          <pre className="overflow-auto rounded-lg bg-surface-raised p-3 text-xs">{json}</pre>
          <a className="inline-block font-bold text-accent underline" download="platform.tfvars.json"
            href={"data:application/json;charset=utf-8," + encodeURIComponent(json)}>Download platform.tfvars.json</a>
        </>}
      </section>
    </div>
  </>;
}
