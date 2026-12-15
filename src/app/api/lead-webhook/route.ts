const MAX_AGE_MS = 5 * 60 * 1000;
const encoder = new TextEncoder();

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

type SlackTextRun = {
  type: "text";
  text: string;
  style?: { bold: true };
};

// Keep labels bold and answers literal, including across longer messages.
function makeSlackBlocks(runs: SlackTextRun[]) {
  const groups: SlackTextRun[][] = [[]];
  let groupLength = 0;
  let totalLength = 0;
  let shortened = false;

  outer: for (const run of runs) {
    for (const character of run.text) {
      if (totalLength + character.length > 38_000) {
        shortened = true;
        break outer;
      }
      if (groupLength + character.length > 1400) {
        groups.push([]);
        groupLength = 0;
      }
      const group = groups[groups.length - 1];
      const previous = group[group.length - 1];
      if (previous && previous.style?.bold === run.style?.bold) {
        previous.text += character;
      } else {
        group.push({ ...run, text: character });
      }
      groupLength += character.length;
      totalLength += character.length;
    }
  }

  const blocks = groups.filter((group) => group.length > 0).map((elements) => ({
    type: "rich_text",
    elements: [{ type: "rich_text_section", elements }],
  }));
  if (shortened) {
    blocks.push({
      type: "rich_text",
      elements: [{
        type: "rich_text_section",
        elements: [{
          type: "text",
          text: "\n\n[Submission shortened; view the full submission in Webflow.]",
        }],
      }],
    });
  }
  return blocks;
}

// Opening the endpoint in a browser checks that it is online.
export async function GET() {
  return Response.json({ message: "Form alert endpoint is online." });
}

export async function POST(request: Request) {
  // These values are stored in Webflow Cloud, outside the public code.
  const slackUrl = process.env.SLACK_WEBHOOK_URL;
  const secret = process.env.WEBFLOW_WEBHOOK_SECRET;
  if (!slackUrl || !secret) {
    return Response.json({ error: "Missing server configuration." }, { status: 503 });
  }

  // Reject requests with missing, malformed, or outdated authentication.
  const timestamp = request.headers.get("x-webflow-timestamp") ?? "";
  const signature = request.headers.get("x-webflow-signature") ?? "";
  const sentAt = Number(timestamp);
  if (
    !/^\d+$/.test(timestamp) ||
    !Number.isSafeInteger(sentAt) ||
    Math.abs(Date.now() - sentAt) > MAX_AGE_MS ||
    !/^[a-f0-9]{64}$/i.test(signature)
  ) {
    return Response.json({ error: "Invalid webhook authentication." }, { status: 401 });
  }

  const rawBody = await request.text();
  if (rawBody.length > 200_000) {
    return Response.json({ error: "Payload too large." }, { status: 413 });
  }

  // Verify the signature against the exact request body Webflow sent.
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["verify"],
  );
  const signatureBytes = Uint8Array.from(
    signature.match(/../g)!,
    (byte) => parseInt(byte, 16),
  );
  const authentic = await crypto.subtle.verify(
    "HMAC",
    key,
    signatureBytes,
    encoder.encode(`${timestamp}:${rawBody}`),
  );
  if (!authentic) {
    return Response.json({ error: "Invalid webhook authentication." }, { status: 401 });
  }

  let event: unknown;
  try {
    event = JSON.parse(rawBody);
  } catch {
    return Response.json({ error: "Invalid JSON." }, { status: 400 });
  }
  if (!isObject(event)) {
    return Response.json({ error: "Invalid event." }, { status: 400 });
  }
  if (event.triggerType !== "form_submission") {
    return Response.json({ ignored: true });
  }
  if (!isObject(event.payload)) {
    return Response.json({ error: "Missing form payload." }, { status: 400 });
  }

  const formName = typeof event.payload.name === "string"
    ? event.payload.name.trim().slice(0, 200) || "Website form"
    : "Website form";
  const sourceLabels: Record<string, string> = {
    "6a9880576ec4624829beb2f5": "Schwabe Chiropractic website",
    "6af279aed6486fe67bc927a1": "Colorado Shockwave (CSW) website",
  };
  const siteId = typeof event.payload.siteId === "string" ? event.payload.siteId : "";
  const sourceLabel = sourceLabels[siteId] ?? "Unidentified website";
  const formData = isObject(event.payload.data) ? event.payload.data : {};
  const runs: SlackTextRun[] = [
    { type: "text", text: `${sourceLabel}\n`, style: { bold: true } },
    { type: "text", text: "New form submission\n" },
    { type: "text", text: "Form: ", style: { bold: true } },
    { type: "text", text: formName },
  ];
  for (const [label, value] of Object.entries(formData)) {
    const answer = value === null || value === ""
      ? "(not provided)"
      : typeof value === "object" ? JSON.stringify(value) ?? "(not provided)" : String(value);
    runs.push(
      { type: "text", text: `\n\n${label.replace(/[-_]/g, " ")}: `, style: { bold: true } },
      { type: "text", text: answer },
    );
  }
  const blocks = makeSlackBlocks(runs);

  // Tell Webflow delivery succeeded only after Slack accepts the alert.
  try {
    const response = await fetch(slackUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      signal: AbortSignal.timeout(6000),
      body: JSON.stringify({
        text: `New form submission — ${sourceLabel}`,
        blocks,
      }),
    });
    if (!response.ok || (await response.text()).trim() !== "ok") {
      return Response.json({ error: "Slack delivery failed." }, { status: 502 });
    }
  } catch {
    return Response.json({ error: "Slack delivery failed." }, { status: 502 });
  }

  return Response.json({ received: true });
}
