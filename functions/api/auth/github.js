const REDIRECT_URI =
  "https://nexus-digital-platform.pages.dev/api/auth/callback";

function randomString(length = 32) {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);

  return Array.from(bytes, byte =>
    byte.toString(16).padStart(2, "0")
  ).join("");
}

async function sha256(value) {
  const data = new TextEncoder().encode(value);
  const hash = await crypto.subtle.digest("SHA-256", data);

  return Array.from(new Uint8Array(hash), byte =>
    byte.toString(16).padStart(2, "0")
  ).join("");
}

async function pkceChallenge(verifier) {
  const data = new TextEncoder().encode(verifier);
  const hash = await crypto.subtle.digest("SHA-256", data);

  let binary = "";
  for (const byte of new Uint8Array(hash)) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

export async function onRequestGet(context) {
  try {
    const clientId = context.env.GITHUB_CLIENT_ID;

    if (!clientId || !context.env.DB) {
      return new Response(
        "NEXUS authentication is not configured correctly.",
        { status: 500 }
      );
    }

    // Generate unique security values.
    const state = randomString(32);
    const verifier = randomString(32);

    const stateHash = await sha256(state);
    const challenge = await pkceChallenge(verifier);

    // Save the hashed state in D1 for ten minutes.
    const expiresAt = Math.floor(Date.now() / 1000) + 600;

    await context.env.DB.prepare(
      `INSERT INTO oauth_states (state_hash, expires_at)
       VALUES (?, ?)`
    )
      .bind(stateHash, expiresAt)
      .run();

    // Keep the original verifier in a secure browser cookie.
    const cookieValue = `${state}.${verifier}`;

    const githubUrl = new URL(
      "https://github.com/login/oauth/authorize"
    );

    githubUrl.searchParams.set("client_id", clientId);
    githubUrl.searchParams.set("redirect_uri", REDIRECT_URI);
    githubUrl.searchParams.set("state", state);
    githubUrl.searchParams.set("scope", "offline_access");
    githubUrl.searchParams.set("code_challenge", challenge);
    githubUrl.searchParams.set("code_challenge_method", "S256");

    return new Response(null, {
      status: 302,
      headers: {
        "Location": githubUrl.toString(),
        "Set-Cookie":
          `nexus_oauth=${cookieValue}; HttpOnly; Secure; SameSite=Lax; Path=/api/auth; Max-Age=600`
      }
    });

  } catch (error) {
    return new Response(
      "Unable to start GitHub authentication. Please try again.",
      { status: 500 }
    );
  }
}
