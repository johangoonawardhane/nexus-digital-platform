const REDIRECT_URI =
  "https://nexus-digital-platform.pages.dev/api/auth/callback";

const SESSION_DURATION = 7 * 24 * 60 * 60;

function getCookie(request, name) {
  const cookies = request.headers.get("Cookie") || "";

  const item = cookies
    .split(";")
    .map(value => value.trim())
    .find(value => value.startsWith(`${name}=`));

  return item ? item.slice(name.length + 1) : null;
}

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

function base64(bytes) {
  let binary = "";

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary);
}

async function encryptToken(token, secret) {
  const keyBytes = Uint8Array.from(
    atob(secret),
    character => character.charCodeAt(0)
  );

  if (keyBytes.length !== 32) {
    throw new Error("Invalid encryption key.");
  }

  const key = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "AES-GCM" },
    false,
    ["encrypt"]
  );

  const iv = crypto.getRandomValues(new Uint8Array(12));

  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    new TextEncoder().encode(token)
  );

  const combined = new Uint8Array(
    iv.length + encrypted.byteLength
  );

  combined.set(iv);
  combined.set(new Uint8Array(encrypted), iv.length);

  return base64(combined);
}

function errorResponse(message, status = 400) {
  return new Response(message, {
    status,
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}

export async function onRequestGet(context) {
  const { request, env } = context;

  try {
    const url = new URL(request.url);

    // Handle a user cancelling GitHub authorization.
    if (url.searchParams.has("error")) {
      return errorResponse(
        "GitHub authorization was cancelled. You can return to NEXUS and try again."
      );
    }

    const code = url.searchParams.get("code");
    const state = url.searchParams.get("state");
    const oauthCookie = getCookie(request, "nexus_oauth");

    if (!code || !state || !oauthCookie) {
      return errorResponse(
        "The GitHub login response was incomplete. Please try again."
      );
    }

    // Recover the state and PKCE verifier from the secure cookie.
    const separator = oauthCookie.indexOf(".");

    if (separator === -1) {
      return errorResponse("Invalid login security information.");
    }

    const cookieState = oauthCookie.slice(0, separator);
    const verifier = oauthCookie.slice(separator + 1);

    if (cookieState !== state || !verifier) {
      return errorResponse("Login security verification failed.");
    }

    // Verify that the state exists and has not expired.
    const stateHash = await sha256(state);
    const savedState = await env.DB.prepare(
      `SELECT state_hash, expires_at
       FROM oauth_states
       WHERE state_hash = ?`
    )
      .bind(stateHash)
      .first();

    if (
      !savedState ||
      savedState.expires_at < Math.floor(Date.now() / 1000)
    ) {
      return errorResponse(
        "Your login session expired. Please start again."
      );
    }

    // Consume the state so it cannot be reused.
    await env.DB.prepare(
      "DELETE FROM oauth_states WHERE state_hash = ?"
    )
      .bind(stateHash)
      .run();

    if (
      !env.GITHUB_CLIENT_ID ||
      !env.GITHUB_CLIENT_SECRET ||
      !env.TOKEN_ENCRYPTION_KEY
    ) {
      throw new Error("Authentication configuration is incomplete.");
    }

    // Exchange the authorization code with GitHub.
    const tokenResponse = await fetch(
      "https://github.com/login/oauth/access_token",
      {
        method: "POST",
        headers: {
          "Accept": "application/json",
          "Content-Type": "application/x-www-form-urlencoded"
        },
        body: new URLSearchParams({
          client_id: env.GITHUB_CLIENT_ID,
          client_secret: env.GITHUB_CLIENT_SECRET,
          code,
          redirect_uri: REDIRECT_URI,
          code_verifier: verifier
        })
      }
    );

    const tokenData = await tokenResponse.json();

    if (
      !tokenResponse.ok ||
      tokenData.error ||
      !tokenData.access_token
    ) {
      return errorResponse(
        "GitHub could not complete authorization. Please try again.",
        401
      );
    }

    // Retrieve the authenticated GitHub user's profile.
    const profileResponse = await fetch(
      "https://api.github.com/user",
      {
        headers: {
          "Accept": "application/vnd.github+json",
          "Authorization": `Bearer ${tokenData.access_token}`,
          "X-GitHub-Api-Version": "2022-11-28",
          "User-Agent": "NEXUS-Website-Studio"
        }
      }
    );

    if (!profileResponse.ok) {
      throw new Error("Unable to retrieve GitHub profile.");
    }

    const profile = await profileResponse.json();

    if (
      !Number.isSafeInteger(profile.id) ||
      !profile.login
    ) {
      throw new Error("Invalid GitHub profile.");
    }

    // Create or update the NEXUS user.
    const userId = crypto.randomUUID();

    const user = await env.DB.prepare(
      `INSERT INTO users (
        id,
        github_user_id,
        github_login,
        display_name,
        avatar_url
      )
      VALUES (?, ?, ?, ?, ?)
      ON CONFLICT(github_user_id) DO UPDATE SET
        github_login = excluded.github_login,
        display_name = excluded.display_name,
        avatar_url = excluded.avatar_url,
        updated_at = CURRENT_TIMESTAMP
      RETURNING id`
    )
      .bind(
        userId,
        profile.id,
        profile.login,
        profile.name || null,
        profile.avatar_url || null
      )
      .first();

    if (!user?.id) {
      throw new Error("Unable to create NEXUS account.");
    }

    // Encrypt GitHub tokens before storing them.
    const encryptedAccessToken = await encryptToken(
      tokenData.access_token,
      env.TOKEN_ENCRYPTION_KEY
    );

    const encryptedRefreshToken = tokenData.refresh_token
      ? await encryptToken(
          tokenData.refresh_token,
          env.TOKEN_ENCRYPTION_KEY
        )
      : null;

    const now = Math.floor(Date.now() / 1000);

    const accessExpiresAt = Number.isFinite(
      Number(tokenData.expires_in)
    )
      ? now + Number(tokenData.expires_in)
      : null;

    const refreshExpiresAt = Number.isFinite(
      Number(tokenData.refresh_token_expires_in)
    )
      ? now + Number(tokenData.refresh_token_expires_in)
      : null;

    await env.DB.prepare(
      `INSERT INTO github_connections (
        user_id,
        encrypted_access_token,
        encrypted_refresh_token,
        access_token_expires_at,
        refresh_token_expires_at
      )
      VALUES (?, ?, ?, ?, ?)
      ON CONFLICT(user_id) DO UPDATE SET
        encrypted_access_token = excluded.encrypted_access_token,
        encrypted_refresh_token = excluded.encrypted_refresh_token,
        access_token_expires_at = excluded.access_token_expires_at,
        refresh_token_expires_at = excluded.refresh_token_expires_at,
        updated_at = CURRENT_TIMESTAMP`
    )
      .bind(
        user.id,
        encryptedAccessToken,
        encryptedRefreshToken,
        accessExpiresAt,
        refreshExpiresAt
      )
      .run();

    // Create a random NEXUS browser session.
    const sessionToken = randomString(32);
    const sessionHash = await sha256(sessionToken);
    const sessionExpiresAt = now + SESSION_DURATION;

    await env.DB.prepare(
      `INSERT INTO sessions (token_hash, user_id, expires_at)
       VALUES (?, ?, ?)`
    )
      .bind(sessionHash, user.id, sessionExpiresAt)
      .run();

    // Return the user to NEXUS with a secure session cookie.
    const headers = new Headers({
      "Location": new URL("/", request.url).toString(),
      "Cache-Control": "no-store"
    });

    headers.append(
      "Set-Cookie",
      `nexus_session=${sessionToken}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${SESSION_DURATION}`
    );

    headers.append(
      "Set-Cookie",
      "nexus_oauth=; HttpOnly; Secure; SameSite=Lax; Path=/api/auth; Max-Age=0"
    );

    return new Response(null, {
      status: 302,
      headers
    });

  } catch (error) {
    // Keep private credentials and internal error details out of responses.
    return errorResponse(
      "NEXUS could not complete GitHub login. Please try again.",
      500
    );
  }
}
