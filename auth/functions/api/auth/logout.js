async function sha256(value) {
  const data = new TextEncoder().encode(value);
  const hash = await crypto.subtle.digest("SHA-256", data);

  return Array.from(new Uint8Array(hash), byte =>
    byte.toString(2).padStart(2, "0")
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

export async function onRequestPost({ request, env }) {
  try {
    // Reject requests originating from another website.
    const origin = request.headers.get("Origin");
    const requestOrigin = new URL(request.url).origin;

    if (origin && origin !== requestOrigin) {
      return Response.json(
        { error: "Request origin not allowed." },
        { status: 403 }
      );
    }

    const sessionToken = getCookie(request, "nexus_session");

    if (sessionToken) {
      const tokenHash = await sha256(sessionToken);

      await env.DB.prepare(
        "DELETE FROM sessions WHERE token_hash = ?"
      )
        .bind(tokenHash)
        .run();
    }

    const headers = new Headers({
      "Cache-Control": "no-store"
    });

    headers.append(
      "Set-Cookie",
      "nexus_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0"
    );

    return Response.json(
      {
        success: true,
        message: "You have been signed out."
      },
      { headers }
    );

  } catch (error) {
    return Response.json(
      { error: "Unable to sign out. Please try again." },
      { status: 500 }
    );
  }
}
