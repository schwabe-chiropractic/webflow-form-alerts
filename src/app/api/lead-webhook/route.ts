const MAX_AGE_MS = 5 * 60 * 1000;
const encoder = new TextEncoder();

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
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
    const formData = isObject(event.payload.data) ? event.payload.data : {};
  const fieldLines = Object.entries(formData).map(([label, value]) => {
    const answer = value === null || value === ""
      ? "(not provided)"
      : typeof value === "object" ? JSON.stringify(value) : String(value);
    return `${label.replace(/[-_]/g, " ")}: ${answer}`;
  });
  const fullMessage = [
    `New Webflow form submission received.\nForm: ${formName}`,
    ...fieldLines,
  ].join("\n\n");

  // Keep unusually large submissions within Slack's message limits.
  const message = fullMessage.length > 38_000
    ? `${fullMessage.slice(0, 38_000).replace(/[\uD800-\uDBFF]$/, "")}\n\n[Submission shortened; view the full submission in Webflow.]`
    : fullMessage;

  // Split longer messages into sections while preserving emoji characters.
  const blocks = (message.match(/[\s\S]{1,1400}/gu) ?? []).map((text) => ({
    type: "section",
    text: { type: "plain_text", text },
  }));

  // Tell Webflow delivery succeeded only after Slack accepts the alert.
  try {
    const response = await fetch(slackUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      signal: AbortSignal.timeout(6000),
      body: JSON.stringify({
        text: "New Webflow form submission received.",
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
