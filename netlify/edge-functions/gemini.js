const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, X-Proxy-Pin",
};

function getEnv(name) {
  const val =
    (globalThis.Netlify && Netlify.env && Netlify.env.get(name)) ||
    (typeof process !== "undefined" && process.env && process.env[name]) ||
    "";
  return String(val).trim();
}

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...CORS_HEADERS, "Content-Type": "application/json; charset=utf-8" },
  });
}

export default async (req) => {
  if (req.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  const keyCandidates = [getEnv("aistudio"), getEnv("GEMINI_API_KEY")];
  const apiKey = keyCandidates.find((k) => k.startsWith("AIza")) || keyCandidates.find(Boolean) || "";
  if (!apiKey) {
    return jsonResponse({ error: "GEMINI_API_KEY is not configured on Netlify" }, 500);
  }

  const requiredPin = getEnv("PROXY_PIN");

  if (req.method === "GET") {
    if (requiredPin) {
      const url = new URL(req.url);
      const providedPin = req.headers.get("x-proxy-pin") || url.searchParams.get("pin") || "";
      if (providedPin !== requiredPin) {
        return jsonResponse({ error: "Неверный PIN-код прокси" }, 401);
      }
    }
    const r = await fetch(`https://generativelanguage.googleapis.com/v1beta/models?key=${encodeURIComponent(apiKey)}`);
    const data = await r.json();
    const models = (data.models || [])
      .filter((m) => (m.supportedGenerationMethods || []).includes("generateContent"))
      .map((m) => ({ id: m.name.replace(/^models\//, ""), name: m.displayName }));
    return jsonResponse({ models }, r.status);
  }

  if (req.method !== "POST") {
    return jsonResponse({ error: "Method Not Allowed" }, 405);
  }

  let body;
  try {
    body = await req.json();
  } catch {
    return jsonResponse({ error: "Invalid JSON body" }, 400);
  }

  if (requiredPin) {
    const providedPin = req.headers.get("x-proxy-pin") || body.pin || "";
    if (providedPin !== requiredPin) {
      return jsonResponse({ error: "Неверный PIN-код прокси" }, 401);
    }
  }

  const model = (body.model || "gemini-3.5-flash").replace(/[^a-zA-Z0-9._-]/g, "");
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

  if (body.stream === true) {
    const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${model}:streamGenerateContent?alt=sse&key=${encodeURIComponent(apiKey)}`;
    const encoder = new TextEncoder();

    const stream = new ReadableStream({
      async start(controller) {
        const keepalive = setInterval(() => {
          try {
            controller.enqueue(encoder.encode(": keepalive\n\n"));
          } catch {
            clearInterval(keepalive);
          }
        }, 3000);

        try {
          const upstream = await fetch(endpoint, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload),
          });

          if (!upstream.ok) {
            const errText = await upstream.text();
            controller.enqueue(
              encoder.encode(`data: ${JSON.stringify({ proxyError: { status: upstream.status, body: errText } })}\n\n`)
            );
            return;
          }

          const reader = upstream.body.getReader();
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            clearInterval(keepalive);
            controller.enqueue(value);
          }
        } catch (err) {
          controller.enqueue(
            encoder.encode(`data: ${JSON.stringify({ proxyError: { status: 502, body: err.message || "Upstream error" } })}\n\n`)
          );
        } finally {
          clearInterval(keepalive);
          try {
            controller.close();
          } catch {
            // Already closed
          }
        }
      },
    });

    return new Response(stream, {
      status: 200,
      headers: {
        ...CORS_HEADERS,
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-cache",
      },
    });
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
    return new Response(text, {
      status: upstream.status,
      headers: { ...CORS_HEADERS, "Content-Type": "application/json; charset=utf-8" },
    });
  } catch (err) {
    return jsonResponse({ error: err.message || "Upstream request failed" }, 502);
  }
};
