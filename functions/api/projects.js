async function sha256(value) {
  const data = new TextEncoder().encode(value);
  const hash = await crypto.subtle.digest("SHA-256", data);

  return Array.from(new Uint8Array(hash), byte =>
    byte.toString(16).padStart(2, "0")
  ).join("");
}

function getCookie(request, name) {
  const cookies = request.headers.get("Cookie") || "";

  const item = cookies
    .split(";")
    .map(value => value.trim())
    .find(value => value.startsWith(`${name}=`));

  return item ? item.slice(name.length + 1) : null;
}

function response(data, status = 200) {
  return Response.json(data, {
    status,
    headers: { "Cache-Control": "no-store" }
  });
}

async function getUser(request, env) {
  const sessionToken = getCookie(request, "nexus_session");

  if (!sessionToken) return null;

  const tokenHash = await sha256(sessionToken);
  const now = Math.floor(Date.now() / 1000);

  return env.DB.prepare(
    `SELECT users.id, users.github_login
     FROM sessions
     JOIN users ON users.id = sessions.user_id
     WHERE sessions.token_hash = ?
       AND sessions.expires_at > ?`
  )
    .bind(tokenHash, now)
    .first();
}

async function readBody(request) {
  const length = Number(request.headers.get("Content-Length") || 0);

  if (length > 600000) {
    throw new Error("The project is too large.");
  }

  const body = await request.json();

  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new Error("Invalid request data.");
  }

  return body;
}

function validProject(body) {
  return (
    typeof body.name === "string" &&
    body.name.trim().length > 0 &&
    body.name.trim().length <= 60 &&
    typeof body.html === "string" &&
    body.html.length <= 500000
  );
}

export async function onRequest({ request, env }) {
  try {
    const user = await getUser(request, env);

    if (!user) {
      return response({
        success: false,
        error: "Please sign in to NEXUS again."
      }, 401);
    }

    const method = request.method.toUpperCase();

    if (method === "GET") {
      const result = await env.DB.prepare(
        `SELECT
          id,
          name,
          html,
          repository_owner,
          repository_name,
          repository_url,
          pages_url,
          deployment_status,
          created_at,
          updated_at
         FROM projects
         WHERE user_id = ?
         ORDER BY updated_at DESC`
      )
        .bind(user.id)
        .all();

      return response({
        success: true,
        projects: result.results || []
      });
    }

    if (!["POST", "PUT"].includes(method)) {
      return response({
        success: false,
        error: "Method not supported."
      }, 405);
    }

    const origin = request.headers.get("Origin");
    const expectedOrigin = new URL(request.url).origin;

    if (origin && origin !== expectedOrigin) {
      return response({
        success: false,
        error: "Request origin not allowed."
      }, 403);
    }

    const body = await readBody(request);

    if (!validProject(body)) {
      return response({
        success: false,
        error: "Enter a valid website name and HTML code."
      }, 400);
    }

    const name = body.name.trim();
    const html = body.html;

    if (method === "POST") {
      const id = crypto.randomUUID();

      await env.DB.prepare(
        `INSERT INTO projects (
          id,
          user_id,
          name,
          html,
          deployment_status
        )
        VALUES (?, ?, ?, ?, 'draft')`
      )
        .bind(id, user.id, name, html)
        .run();

      const project = await env.DB.prepare(
        `SELECT *
         FROM projects
         WHERE id = ? AND user_id = ?`
      )
        .bind(id, user.id)
        .first();

      return response({
        success: true,
        message: "Your NEXUS website has been saved.",
        project
      }, 201);
    }

    if (method === "PUT") {
      if (
        typeof body.id !== "string" ||
        !/^[0-9a-f-]{36}$/i.test(body.id)
      ) {
        return response({
          success: false,
          error: "Invalid project ID."
        }, 400);
      }

      const existing = await env.DB.prepare(
        `SELECT id
         FROM projects
         WHERE id = ? AND user_id = ?`
      )
        .bind(body.id, user.id)
        .first();

      if (!existing) {
        return response({
          success: false,
          error: "Project not found."
        }, 404);
      }

      await env.DB.prepare(
        `UPDATE projects
         SET name = ?,
             html = ?,
             updated_at = CURRENT_TIMESTAMP
         WHERE id = ? AND user_id = ?`
      )
        .bind(name, html, body.id, user.id)
        .run();

      const project = await env.DB.prepare(
        `SELECT *
         FROM projects
         WHERE id = ? AND user_id = ?`
      )
        .bind(body.id, user.id)
        .first();

      return response({
        success: true,
        message: "Your changes have been saved.",
        project
      });
    }

  } catch (error) {
    return response({
      success: false,
      error: "NEXUS couldn't save your project. Please try again."
    }, 500);
  }
}
