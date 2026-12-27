import { useState, type FormEvent } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { useApi, useMe } from "../api/ApiProvider";
import { PageHeader } from "../components/layout/PageHeader";
import { ScimProvisioningSection } from "../components/settings/ScimProvisioningSection";
import { Button } from "../components/ui/button";

const panel = "rounded-2xl border border-border-subtle bg-surface p-5 shadow-panel space-y-4";
const input = "mt-1 w-full rounded-lg border border-border-subtle bg-surface p-2 text-sm text-ink";
const link = "font-semibold text-link underline underline-offset-4";
const tabs = ["Sign-in", "Provisioning", "Users", "Groups"] as const;
type Tab = typeof tabs[number];

export function IdentityPage() {
  const me = useMe();
  const [tab, setTab] = useState<Tab>("Sign-in");
  if (me.isPending) return <p>Checking access…</p>;
  if (!me.data?.is_admin) return <p>Administrator access required.</p>;
  return (
    <div className="space-y-5 text-sm text-ink">
      <PageHeader eyebrow="Admin" title="Identity & access"
        description="Manage how people sign in and which users and groups your directory provides." />
      <nav className="flex flex-wrap gap-2" aria-label="Identity sections">
        {tabs.map((label) => (
          <Button key={label} variant={label === tab ? "default" : "outline"}
            aria-pressed={label === tab} onClick={() => setTab(label)}>{label}</Button>
        ))}
      </nav>
      {tab === "Sign-in" && <SignIn />}
      {tab === "Provisioning" && <>
        <section className={panel}>
          <h2 className="text-base font-bold">Connect your directory with SCIM</h2>
          <ol className="list-decimal space-y-2 pl-5 text-ink-dim">
            <li>Enable SCIM 2.0 provisioning in your identity provider. Copy the base URL below into its connector.</li>
            <li>Mint a token here and paste it into the connector’s bearer token field. The token appears only once.</li>
            <li>Assign a pilot user and group in the provider, then start provisioning there. Check the counts below and review group membership.</li>
          </ol>
          <Link className={link} to="/audit?actor_type=scim">View provisioning events</Link>
        </section>
        <ScimProvisioningSection />
      </>}
      {(tab === "Users" || tab === "Groups") && <Directory key={tab} users={tab === "Users"} />}
    </div>
  );
}

function SignIn() {
  const api = useApi();
  const query = useQuery({ queryKey: ["identity-settings"], queryFn: () => api.getIdentity(), gcTime: 0, retry: false });
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [destination, setDestination] = useState("");
  const data = query.data;
  if (query.isPending) return <p>Reading sign-in settings…</p>;
  if (!data || query.isError) return <p role="alert">Sign-in settings unavailable. Check the identity service or open Provisioning.</p>;

  async function test(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const fields = new FormData(form);
    // Never place client secrets in React state, query keys, mutation history or browser storage.
    const secret = String(fields.get("secret"));
    (form.elements.namedItem("secret") as HTMLInputElement).value = "";
    setBusy(true);
    setMessage("");
    setDestination("");
    try {
      const result = await api.updateIdentity({ action: "test", issuer: String(fields.get("issuer")),
        client_id: String(fields.get("clientId")).trim(), client_secret: secret });
      if (!result.url || new URL(result.url).protocol !== "https:") throw new Error();
      setDestination(result.url);
      await query.refetch();
    } catch {
      setMessage("Could not start sign-in. Check the issuer’s discovery document and client configuration.");
    } finally { setBusy(false); }
  }

  async function change(action: "activate" | "reset") {
    if (!data) return;
    setBusy(true);
    setMessage("");
    try {
      if (action === "activate" && data.pending?.verified) {
        await api.updateIdentity({ action, current: data.revision, revision: data.pending.revision });
      } else if (action === "reset" && data.revision) {
        if (!window.confirm("Restore the Terraform provider for all new sign-ins? Check its credentials first.")) return;
        await api.updateIdentity({ action, current: data.revision, confirm: "RESTORE" });
      } else return;
      setDestination("");
      setMessage("Sign-in settings updated. Verify in a separate browser before closing this session.");
      await query.refetch();
    } catch {
      setMessage("Could not change sign-in. Refresh settings and repeat the test.");
    } finally { setBusy(false); }
  }

  const pending = data.pending;
  return (
    <div className="grid gap-5 lg:grid-cols-2">
      <section className={panel}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-base font-bold">Active OIDC provider</h2>
          <Button variant="outline" disabled={query.isFetching || busy} onClick={() => void query.refetch()}>Refresh status</Button>
        </div>
        <dl className="space-y-3 break-all">
          {[["Managed by", data.revision ? "Console" : "Terraform"], ["Issuer", data.issuer],
            ["Client ID", data.client_id], ["Redirect URI", data.redirect]].map(([label, value]) =>
            <div key={label}><dt className="text-xs text-ink-muted">{label}</dt><dd className="mt-1 font-mono">{value}</dd></div>)}
        </dl>
        {data.revision && <Button variant="outline" disabled={busy} onClick={() => void change("reset")}>Restore Terraform sign-in</Button>}
        {message && <p role="status">{message}</p>}
      </section>
      <section className={panel}>
        <h2 className="text-base font-bold">Connect an OpenID provider</h2>
        {!data.issuers.length ? <p className="text-ink-dim">Terraform manages sign-in. To enable changes here, ask your operator to approve trusted issuers in <code>console_oidc_issuers</code>. Directory provisioning works independently.</p> : <>
          <p className="text-ink-dim">Register the redirect URI on a confidential OIDC client. Enable verified email, RS256 and client secret POST. Discovery fills in the endpoints.</p>
          <form onSubmit={test} className="space-y-3">
            <label className="block">Approved issuer<select className={input} name="issuer" required>
              {data.issuers.map((issuer) => <option key={issuer}>{issuer}</option>)}
            </select></label>
            <label className="block">Client ID<input className={input} name="clientId" required maxLength={1024} autoComplete="off" /></label>
            <label className="block">Client secret<input className={input} name="secret" type="password" autoComplete="new-password" required maxLength={1024} /></label>
            <Button type="submit" disabled={busy}>Start sign-in test</Button>
          </form>
          <p className="text-xs text-ink-muted">The secret is stored as an encrypted AWS parameter. Starting a test replaces any pending test. Active sign-in stays unchanged.</p>
          {pending && pending.revision !== data.revision && <div className="space-y-3 border-t border-border-subtle pt-4">
            <p className="break-all">{pending.issuer} · {pending.client_id}</p>
            {pending.verified ? <>
              <p>Administrator verified. Activation changes sign-in for everyone.</p>
              <Button disabled={busy} onClick={() => void change("activate")}>Activate verified provider</Button>
            </> : <>
              {destination && <a className={link} href={destination} target="_blank" rel="noopener noreferrer">Verify in a new tab</a>}
              <p>Sign in as the same administrator within ten minutes, then refresh status. If you lost the test link, start another test.</p>
            </>}
          </div>}
        </>}
      </section>
    </div>
  );
}

function Directory({ users }: { users: boolean }) {
  const api = useApi();
  const [search, setSearch] = useState("");
  const query = useQuery({ queryKey: ["identity-directory"], queryFn: () => api.getDirectory(), gcTime: 0, retry: false });
  if (query.isPending) return <p>Reading directory…</p>;
  if (query.isError) return <p role="alert">Could not read the directory. Check provisioning health.</p>;
  const names = new Map(query.data.users.map(u => [u.id, u.email || u.name || u.id]));
  const membership = new Map<string, string[]>();
  for (const group of query.data.groups) for (const id of group.members) {
    const list = membership.get(id) ?? [];
    list.push(group.name || group.id);
    membership.set(id, list);
  }
  const rows = users ? query.data.users.map(u => ({ id: u.id, name: names.get(u.id), detail: u.active ? "Active" : "Inactive",
    members: membership.get(u.id) ?? [] })) : query.data.groups.map(g => ({ id: g.id, name: g.name || g.id,
      detail: g.members.length + (g.members.length === 1 ? " member" : " members"), members: g.members.map(id => names.get(id) ?? id) }));
  const filtered = rows.filter(row => [row.name, row.id, ...row.members].join(" ").toLowerCase().includes(search.trim().toLowerCase()));
  return <section className={panel}>
    <div className="flex flex-wrap items-center justify-between gap-3">
      <h2 className="text-base font-bold">{users ? "Provisioned users" : "Directory groups"} · {filtered.length}</h2>
      <Button variant="outline" onClick={() => void query.refetch()}>Refresh directory</Button>
    </div>
    <input className={input} type="search" aria-label="Search directory" placeholder="Search by email, group or ID" value={search} onChange={e => setSearch(e.target.value)} />
    {!filtered.length && <p>{rows.length ? "No matches." : "No records yet. Configure provisioning in your identity provider."}</p>}
    {filtered.map(row => <details key={row.id} className="border-t border-border-subtle py-3">
      <summary className="cursor-pointer break-all font-semibold">{row.name} · {row.detail}</summary>
      <p className="my-2 break-all font-mono text-xs text-ink-muted">{row.id}</p>
      <p className="break-all">{row.members.join(", ") || "No memberships"}</p>
    </details>)}
    <Link className={link} to="/settings">Manage group eligibility in Access rules</Link>
  </section>;
}
