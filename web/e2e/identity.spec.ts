import { expect, test } from "./fixtures";

test("identity setup stages a test, activates only after verification and shows SCIM membership", async ({signedInAdmin: page}) => {
  const issuer = "https://id.example.org";
  const pending = {issuer, client_id: "demo", revision: "version", verified: false};
  let started = false;
  let activated = false;
  await page.route("**/v1/identity", route => route.fulfill({ json: {
    issuer: activated ? issuer : "https://bootstrap.example.org", client_id: activated ? "demo" : "original",
    issuers: [issuer], redirect: "https://api.example.org/oauth/callback",
    pending: started ? pending : null, revision: activated ? "version" : null,
  }}));
  await page.route("**/v1/identity/test", route => {
    started = true;
    return route.fulfill({json:{url:issuer + "/authorize"}});
  });
  await page.route("**/v1/identity/activate", route => {
    expect(route.request().postDataJSON()).toEqual({revision:"version",current:null});
    activated = true;
    return route.fulfill({json:{ok:true}});
  });
  await page.route("**/v1/identity/directory", route => route.fulfill({json:{
    users:[{id:"u1",email:"operator@example.org",active:true}],
    groups:[{id:"g1",name:"Platform engineering",members:["u1"]}],
  }}));
  await page.goto("/identity");
  await expect(page.getByText("Active OIDC provider")).toBeVisible();
  if (process.env.CAPTURE_SCREENSHOTS === "1") {
    await page.screenshot({ path: "screenshots/identity.png", fullPage: true, animations: "disabled" });
  }
  await page.getByLabel("Client ID", {exact:true}).fill("demo");
  const field = page.getByLabel("Client secret", {exact:true});
  await field.fill("sample-input");
  await page.getByRole("button",{name:"Start sign-in test"}).click();
  await expect(page.getByRole("link",{name:"Verify in a new tab"})).toBeVisible();
  await expect(field).toHaveValue("");
  const activate = page.getByRole("button",{name:"Activate verified provider"});
  await expect(activate).toHaveCount(0);
  pending.verified = true;
  await page.getByRole("button",{name:"Refresh status"}).click();
  await activate.click();
  await expect(page.getByRole("button",{name:"Restore Terraform sign-in"})).toBeVisible();
  await page.getByRole("button",{name:"Provisioning",exact:true}).click();
  await expect(page.getByRole("button",{name:"Mint token"})).toBeVisible();
  await page.getByRole("button",{name:"Users",exact:true}).click();
  await page.getByText("operator@example.org · Active").click();
  await expect(page.getByText("Platform engineering",{exact:true})).toBeVisible();
  await page.getByRole("button",{name:"Groups",exact:true}).click();
  await page.getByText("Platform engineering · 1 member").click();
  await expect(page.getByText("operator@example.org",{exact:true})).toBeVisible();
});

test("ordinary users cannot load identity configuration",async ({signedIn:page})=>{
  let calls=0;
  await page.route("**/v1/identity**",route=>{calls++;return route.abort();});
  await page.goto("/identity");
  await expect(page.getByText("Administrator access required.")).toBeVisible();
  expect(calls).toBe(0);
});
