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

export async function onRequestGet({ request, env }) {
  try {
    const sessionToken = getCookie(request, "nexus_session");

    if (!sessionToken) {
      return Response.json(
        { authenticated: false },
        {
          status: 401,
          headers: { "Cache-Control": "no-store" }
        }
      );
    }

    const tokenHash = await sha256(sessionToken);
    const now = Math.floor(Date.now() / 1000);

    const user = await env.DB.prepare(
      `SELECT
        users.id,
        users.github_login,
        users.display_name,
        users.avatar_url,
        sessions.expires_at
      FROM sessions
      INNER JOIN users
        ON users.id = sessions.user_id
      WHERE sessions.token_hash = ?
        AND sessions.expires_at > ?`
    )
      .bind(tokenHash, now)
      .first();

    if (!user) {
      return Response.json(
        { authenticated: false },
        {
          status: 401,
          headers: { "Cache-Control": "no-store" }
        }
      );
    }

    return Response.json(
      {
        authenticated: true,
        user: {
          id: user.id,
          githubLogin: user.github_login,
          displayName: user.display_name,
          avatarUrl: user.avatar_url
        },
        expiresAt: user.expires_at
      },
      {
        headers: { "Cache-Control": "no-store" }
      }
    );

  } catch (error) {
    return Response.json(
      { error: "Unable to check your NEXUS account." },
      {
        status: 500,
        headers: { "Cache-Control": "no-store" }
      }
    );
  }
}
