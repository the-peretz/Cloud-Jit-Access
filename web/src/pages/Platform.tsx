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

function PlatformEditor({ accepting }: { accepting?: boolean }) {
  const live = useProviders();
  const [profile, setProfile] = useState<Profile>("conservative");
  const [overrides, setOverrides] = useState<Partial<Record<keyof typeof features, boolean>>>({});
  const [sync, setSync] = useState(false);
  const [selected, setSelected] = useState<Vendor[]>([]);
  const [inputs, setInputs] = useState<Record<string, string>>({});
  const { values, errors } = buildDraft(profile, selected, inputs, sync, overrides);
  const json = JSON.stringify(values, null, 2);

  return <>
    <PageHeader title="Platform" eyebrow="Administration"
      description="Check deployed access and prepare Terraform inputs offline. Keep credentials in your secret manager." />
    <div className="space-y-5 text-sm text-ink">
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
        <div className="flex gap-2">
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
      <section className={panel}>
        <h2 className="font-bold">2 · Draft providers</h2>
        <p className="text-ink-muted">Select providers to enable. Test live reads separately from a configured operator shell.</p>
        <div className="grid gap-3 lg:grid-cols-2">
          {vendors.map(id => {
            const provider = providers[id];
            const active = selected.includes(id);
            return <div key={id} className="space-y-3 rounded-lg border border-border-subtle p-4">
              <label className={row}><input type="checkbox" checked={active}
                onChange={() => setSelected(active ? selected.filter(v => v !== id) : [...selected, id])} />
                {provider.label}</label>
              {active && <>
                <p className="text-ink-muted">{provider.guide}</p>
                {provider.fields.map(([key, label, , destination]) =>
                  <label key={key} className="block">{label}
                    <input disabled={sync && destination === "mapping"} autoComplete="off" className="mt-1 block w-full rounded border border-border-subtle bg-surface-raised p-2"
                      value={inputs[key] ?? ""} aria-invalid={errors.includes(label)}
                      onChange={e => setInputs({ ...inputs, [key]: e.target.value })} />
                  </label>)}
                {id !== "sandbox" && <code className="block break-all text-xs">
                  python -m scripts.platform_admin check --target {id === "github" ? "github:ORG_ID" : id + ":DEPLOYMENT_ACCOUNT"}
                </code>}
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
