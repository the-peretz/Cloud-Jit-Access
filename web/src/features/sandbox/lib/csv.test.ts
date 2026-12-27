// web/src/features/sandbox/lib/csv.test.ts
//
// The FinOps export. Three ways a hand-rolled CSV goes wrong silently: a field
// with a comma / quote / newline shifts every column after it, a leading
// `=`/`+`/`-`/`@` runs as a formula when the file is opened in a spreadsheet, and a
// null prints as the word "null". Every test reads the output back through an
// RFC 4180 parser, so it checks what a spreadsheet would see, not a substring.
import { SANDBOX_LEASES } from "../../../mocks/sandbox";
import type { SandboxLease } from "../types";
import { CSV_COLUMNS, leasesToCsv } from "./csv";

/** A minimal RFC 4180 reader: quoted fields, doubled quotes, CRLF or LF rows. */
function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quoted) {
      if (ch === '"' && text[i + 1] === '"') {
        field += '"';
        i++;
      } else if (ch === '"') {
        quoted = false;
      } else {
        field += ch;
      }
    } else if (ch === '"') {
      quoted = true;
    } else if (ch === ",") {
      row.push(field);
      field = "";
    } else if (ch === "\r" || ch === "\n") {
      if (ch === "\r" && text[i + 1] === "\n") i++;
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else {
      field += ch;
    }
  }
  if (field !== "" || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows;
}

function lease(overrides: Partial<SandboxLease> = {}): SandboxLease {
  return { ...SANDBOX_LEASES.active, ...overrides };
}

/** The data row of a one-lease export, keyed by column name. */
function rowOf(overrides: Partial<SandboxLease>): Record<string, string> {
  const [header, row] = parseCsv(leasesToCsv([lease(overrides)]));
  return Object.fromEntries(header.map((name, i) => [name, row[i]]));
}

describe("leasesToCsv", () => {
  it("writes exactly the agreed header, in order", () => {
    expect(leasesToCsv([]).split("\r\n")[0]).toBe(
      "lease_id,holder_email,team,account_id,account_name,status,end_reason,created_at," +
        "started_at,expires_at,extended,last_spend_usd,jira_ref,justification",
    );
    expect(CSV_COLUMNS).toHaveLength(14);
  });

  it("ends every record with CRLF, header included, and has no blank trailing row", () => {
    const text = leasesToCsv([lease(), lease({ lease_id: "lease-2" })]);
    expect(text.endsWith("\r\n")).toBe(true);
    expect(parseCsv(text)).toHaveLength(3);
  });

  it("round-trips a full lease through a parser", () => {
    const source = lease({
      justification: 'Say "hi", then\nrepeat',
      jira_ref: "https://api.test/browse/RND-1",
    });
    const [header, row] = parseCsv(leasesToCsv([source]));
    expect(header).toEqual([...CSV_COLUMNS]);
    expect(row).toEqual([
      source.lease_id,
      source.holder_email,
      source.team,
      source.account_id,
      source.account_name,
      "active",
      "",
      source.created_at,
      source.started_at,
      source.expires_at,
      "false",
      "36.4",
      "https://api.test/browse/RND-1",
      'Say "hi", then\nrepeat',
    ]);
  });

  it("round-trips many leases without shifting a column", () => {
    const leases = Object.values(SANDBOX_LEASES).map((l, i) =>
      lease({ ...l, justification: `row ${i}, with "quotes"\r\nand a break` }),
    );
    const rows = parseCsv(leasesToCsv(leases));
    expect(rows).toHaveLength(leases.length + 1);
    for (const row of rows) expect(row).toHaveLength(CSV_COLUMNS.length);
    expect(rows.slice(1).map((r) => r[0])).toEqual(leases.map((l) => l.lease_id));
    expect(rows.slice(1).map((r) => r[13])).toEqual(leases.map((l) => l.justification));
  });
});

describe("csv escaping", () => {
  it("escapes commas, quotes and newlines", () => {
    const text = leasesToCsv([lease({ justification: 'a,b "c"\nd\re' })]);
    expect(text).toContain('"a,b ""c""\nd\re"');
    expect(rowOf({ justification: 'a,b "c"\nd\re' }).justification).toBe('a,b "c"\nd\re');
  });

  it("leaves a plain field unquoted", () => {
    expect(leasesToCsv([lease({ justification: "plain text" })])).toContain(",plain text\r\n");
  });

  it("quotes a field holding only a quote", () => {
    expect(rowOf({ justification: '"' }).justification).toBe('"');
    expect(leasesToCsv([lease({ justification: '"' })])).toContain(',""""\r\n');
  });
});

describe("csv formula-injection guard", () => {
  it.each(["=", "+", "-", "@"])("prefixes a field starting with %s", (prefix) => {
    const value = `${prefix}HYPERLINK("https://api.test/x","click")`;
    expect(rowOf({ justification: value }).justification).toBe(`'${value}`);
  });

  it("guards every text column, not just the justification", () => {
    const row = rowOf({
      holder_email: "=a",
      team: "+b",
      account_name: "-c",
      jira_ref: "@d",
    });
    expect([row.holder_email, row.team, row.account_name, row.jira_ref]).toEqual([
      "'=a",
      "'+b",
      "'-c",
      "'@d",
    ]);
  });

  it.each([" =1+1", "\t=1+1", "\r=1+1", "\n=1+1", "  \t@x"])(
    "neutralises a formula hidden behind leading whitespace: %j",
    (value) => {
      expect(rowOf({ justification: value }).justification.startsWith("'")).toBe(true);
    },
  );

  it("guards a leading tab or carriage return by itself", () => {
    expect(rowOf({ justification: "\tplain" }).justification).toBe("'\tplain");
  });

  it("does not touch a safe value or an operator in the middle", () => {
    expect(rowOf({ justification: "build a=b+c-d@e" }).justification).toBe("build a=b+c-d@e");
  });

  it("guards the text before it is quoted, so the quote wraps the prefix", () => {
    expect(leasesToCsv([lease({ justification: "=a,b" })])).toContain(`,"'=a,b"\r\n`);
  });

  it("writes numbers as numbers: a negative spend is not rewritten", () => {
    // last_spend_usd is never negative on the backend; this pins the choice that a
    // number never goes through the text guard (so it can never turn into "'-1").
    expect(rowOf({ last_spend_usd: -1.5 }).last_spend_usd).toBe("-1.5");
    expect(rowOf({ last_spend_usd: 0 }).last_spend_usd).toBe("0");
  });
});

describe("csv nulls and the extended column", () => {
  it("writes an empty field for every null, never the word null", () => {
    const row = rowOf({
      ...SANDBOX_LEASES.failed,
      lease_id: "lease-x",
      justification: null,
      account_id: null,
      started_at: null,
      expires_at: null,
      last_spend_usd: null,
      jira_ref: null,
      team: null,
    });
    expect(row.end_reason).toBe("provisioning_failed");
    for (const name of [
      "team",
      "account_id",
      "account_name",
      "started_at",
      "expires_at",
      "last_spend_usd",
      "jira_ref",
      "justification",
    ]) {
      expect(row[name]).toBe("");
    }
    expect(Object.values(row).join("|")).not.toMatch(/null|undefined|NaN/);
  });

  it("writes an empty field for a spend that is not a finite number", () => {
    expect(rowOf({ last_spend_usd: Number.NaN }).last_spend_usd).toBe("");
    expect(rowOf({ last_spend_usd: Number.POSITIVE_INFINITY }).last_spend_usd).toBe("");
  });

  it("carries the end reason, including admin", () => {
    expect(rowOf({ status: "ended", end_reason: "admin" }).end_reason).toBe("admin");
  });

  it("extended is true only for a confirmed extension", () => {
    const at = "2026-11-03T09:03:00+00:00";
    expect(rowOf({ extension: { status: "confirmed", target_expires_at: at } }).extended).toBe(
      "true",
    );
    for (const status of ["pending", "failed", "cancelled", null] as const) {
      expect(rowOf({ extension: { status, target_expires_at: at } }).extended).toBe("false");
    }
    expect(rowOf({ extension: null }).extended).toBe("false");
  });
});
