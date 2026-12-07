const json = (data, status, origin) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "Access-Control-Allow-Origin": origin,
      "Vary": "Origin"
    }
  });

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin");

    // Only accept browser requests from your bug tracker site.
    if (origin !== env.ALLOWED_ORIGIN) {
      return new Response("Forbidden", { status: 403 });
    }

    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "Access-Control-Allow-Origin": env.ALLOWED_ORIGIN,
          "Access-Control-Allow-Methods": "POST, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type",
          "Access-Control-Max-Age": "86400",
          "Vary": "Origin"
        }
      });
    }

    if (request.method !== "POST") {
      return json({ error: "Method not allowed" }, 405, env.ALLOWED_ORIGIN);
    }

    try {
      const body = await request.json();

      // Quietly reject bots that fill in the hidden honeypot field.
      if (body.website) {
        return json({ ok: true }, 200, env.ALLOWED_ORIGIN);
      }

      const title = typeof body.title === "string" ? body.title.trim() : "";
      const description = typeof body.description === "string"
        ? body.description.trim()
        : "";
      const version = typeof body.version === "string" ? body.version.trim() : "";
      const steps = typeof body.steps === "string" ? body.steps.trim() : "";
      const expected = typeof body.expected === "string" ? body.expected.trim() : "";
      const token = typeof body.turnstileToken === "string"
        ? body.turnstileToken
        : "";

      if (!title || title.length > 120) {
        return json({ error: "Add a title of 1–120 characters." }, 400, env.ALLOWED_ORIGIN);
      }

      if (!description || description.length > 10000) {
        return json({ error: "Add a description (up to 10,000 characters)." }, 400, env.ALLOWED_ORIGIN);
      }

      if (steps.length > 5000 || expected.length > 3000 || version.length > 100) {
        return json({ error: "One of the fields is too long." }, 400, env.ALLOWED_ORIGIN);
      }

      if (!token || token.length > 2048) {
        return json({ error: "Complete the anti-spam check and try again." }, 400, env.ALLOWED_ORIGIN);
      }

      // Verify the Turnstile token on the server. Tokens expire after five minutes
      // and are intended for one-time use.
      const turnstileResponse = await fetch(
        "https://challenges.cloudflare.com/turnstile/v0/siteverify",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            secret: env.TURNSTILE_SECRET_KEY,
            response: token
          })
        }
      );

      const verification = await turnstileResponse.json();

      if (!verification.success) {
        return json(
          { error: "Anti-spam check failed or expired. Please try again." },
          400,
          env.ALLOWED_ORIGIN
        );
      }

      const sections = [
        "## Description",
        description,
        "",
        "## Steps to reproduce",
        steps || "Not provided",
        "",
        "## Expected behavior",
        expected || "Not provided",
        "",
        "## Quakon version",
        version || "Not provided",
        "",
        "---",
        "Submitted through the Quakon bug tracker."
      ];

      const githubResponse = await fetch(
        `https://api.github.com/repos/${encodeURIComponent(env.GITHUB_OWNER)}/${encodeURIComponent(env.GITHUB_REPO)}/issues`,
        {
          method: "POST",
          headers: {
            "Accept": "application/vnd.github+json",
            "Authorization": `Bearer ${env.GITHUB_TOKEN}`,
            "X-GitHub-Api-Version": "2026-03-10",
            "Content-Type": "application/json"
          },
          body: JSON.stringify({
            title: `[Bug] ${title}`,
            body: sections.join("\n"),
            labels: ["bug"]
          })
        }
      );

      if (!githubResponse.ok) {
        // Don’t return GitHub’s response body or credentials to the visitor.
        return json(
          { error: "Could not submit the report right now. Please try again later." },
          502,
          env.ALLOWED_ORIGIN
        );
      }

      const issue = await githubResponse.json();

      return json({ ok: true, issueUrl: issue.html_url }, 201, env.ALLOWED_ORIGIN);
    } catch {
      return json(
        { error: "Could not submit the report. Check your connection and try again." },
        400,
        env.ALLOWED_ORIGIN
      );
    }
  }
};
