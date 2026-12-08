const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, X-Proxy-Pin",
};

export async function handler(event) {
  if (event.httpMethod === "OPTIONS") {
    return { statusCode: 204, headers: CORS_HEADERS, body: "" };
  }

  const apiKey = process.env.GEMINI_API_KEY || process.env.aistudio;
  if (!apiKey) {
    return {
      statusCode: 500,
      headers: { ...CORS_HEADERS, "Content-Type": "application/json" },
      body: JSON.stringify({ error: "GEMINI_API_KEY is not configured on Netlify" }),
    };
  }

  if (event.httpMethod === "GET") {
    const requiredPin = process.env.PROXY_PIN;
    if (requiredPin) {
      const providedPin = event.headers["x-proxy-pin"] || event.headers["X-Proxy-Pin"] || (event.queryStringParameters && event.queryStringParameters.pin) || "";
      if (providedPin !== requiredPin) {
        return {
          statusCode: 401,
          headers: { ...CORS_HEADERS, "Content-Type": "application/json" },
          body: JSON.stringify({ error: "Неверный PIN-код прокси" }),
        };
      }
    }
    const r = await fetch(`https://generativelanguage.googleapis.com/v1beta/models?key=${encodeURIComponent(apiKey)}`);
    const data = await r.json();
    const models = (data.models || [])
      .filter((m) => (m.supportedGenerationMethods || []).includes("generateContent"))
      .map((m) => ({ id: m.name.replace(/^models\//, ""), name: m.displayName }));
    return {
      statusCode: r.status,
      headers: { ...CORS_HEADERS, "Content-Type": "application/json; charset=utf-8" },
      body: JSON.stringify({ models }),
    };
  }

  if (event.httpMethod !== "POST") {
    return {
      statusCode: 405,
      headers: { ...CORS_HEADERS, "Content-Type": "application/json" },
      body: JSON.stringify({ error: "Method Not Allowed" }),
    };
  }

  let body;
  try {
    body = JSON.parse(event.body || "{}");
  } catch {
    return {
      statusCode: 400,
      headers: { ...CORS_HEADERS, "Content-Type": "application/json" },
      body: JSON.stringify({ error: "Invalid JSON body" }),
    };
  }

  const requiredPin = process.env.PROXY_PIN;
  if (requiredPin) {
    const providedPin = event.headers["x-proxy-pin"] || event.headers["X-Proxy-Pin"] || body.pin || "";
    if (providedPin !== requiredPin) {
      return {
        statusCode: 401,
        headers: { ...CORS_HEADERS, "Content-Type": "application/json" },
        body: JSON.stringify({ error: "Неверный PIN-код прокси" }),
      };
    }
  }

  const model = (body.model || "gemini-3.5-flash-lite").replace(/[^a-zA-Z0-9._-]/g, "");
  const contents = body.contents || [
    { role: "user", parts: [{ text: String(body.prompt || "") }] },
  ];

  const payload = { contents };
  if (body.systemInstruction) {
    payload.systemInstruction = body.systemInstruction;
  }
  if (body.generationConfig) {
    payload.generationConfig = body.generationConfig;
  }

  try {
    const upstream = await fetch(
      `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${encodeURIComponent(apiKey)}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      }
    );
    const text = await upstream.text();
    return {
      statusCode: upstream.status,
      headers: { ...CORS_HEADERS, "Content-Type": "application/json; charset=utf-8" },
      body: text,
    };
  } catch (err) {
    return {
      statusCode: 502,
      headers: { ...CORS_HEADERS, "Content-Type": "application/json" },
      body: JSON.stringify({ error: err.message || "Upstream request failed" }),
    };
  }
}
