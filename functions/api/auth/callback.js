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

function jsonError(message, status = 400) {
  return Response.json(
    {
      success: false,
      error: message
    },
    {
      status,
      headers: { "Cache-Control": "no-store" }
    }
  );
}

export async function onRequestGet(context) {
  const { request, env } = context;

  try {
    const url = new URL(request.url);

    // Handle a user cancelling GitHub authorization.
    if (url.searchParams.has("error")) {
      return Response.json(
        {
          success: false,
          stage: "github_authorization",
          error: "authorization_cancelled"
        },
        {
          status: 400,
          headers: { "Cache-Control": "no-store" }
        }
      );
    }

    const code = url.searchParams.get("code");
    const state = url.searchParams.get("state");
    const oauthCookie = getCookie(request, "nexus_oauth");

    if (!code || !state || !oauthCookie) {
      return jsonError(
        "Login information is missing. Please start GitHub login again."
      );
    }

    // Recover the original state and PKCE verifier.
    const separator = oauthCookie.indexOf(".");

    if (separator === -1) {
      return jsonError("Invalid login security information.");
    }

    const cookieState = oauthCookie.slice(0, separator);
    const verifier = oauthCookie.slice(separator + 1);

    if (cookieState !== state || !verifier) {
      return jsonError("Login security verification failed.");
    }

    // Check the saved login state in D1.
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
      savedState.expires_at <= Math.floor(Date.now() / 1000)
    ) {
      return jsonError(
        "Your login session expired. Please start again."
      );
    }

    // Consume the state so it cannot be reused.
    await env.DB.prepare(
      "DELETE FROM oauth_states WHERE state_hash = ?"
    )
      .bind(stateHash)
      .run();

    // Check required Cloudflare secrets.
    if (
      !env.GITHUB_CLIENT_ID ||
      !env.GITHUB_CLIENT_SECRET ||
      !env.TOKEN_ENCRYPTION_KEY
    ) {
      return jsonError(
        "NEXUS authentication is not fully configured.",
        500
      );
    }

    // Exchange the temporary GitHub authorization code.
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

    // Read the response without exposing any returned token.
    const responseText = await tokenResponse.text();

    let tokenData;

    try {
      tokenData = JSON.parse(responseText);
    } catch {
      tokenData = {};
    }

    if (
      !tokenResponse.ok ||
      tokenData.error ||
      !tokenData.access_token
    ) {
      return Response.json(
        {
          success: false,
          stage: "github_token_exchange",
          githubError:
            typeof tokenData.error === "string"
              ? tokenData.error
              : "missing_access_token",
          description:
            typeof tokenData.error_description === "string"
              ? tokenData.error_description.slice(0, 200)
              : "GitHub did not return a valid access token.",
          httpStatus: tokenResponse.status
        },
        {
          status: 502,
          headers: { "Cache-Control": "no-store" }
        }
      );
    }

    // Retrieve the authenticated GitHub account.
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
      return jsonError(
        "GitHub supplied a token, but NEXUS could not retrieve your account profile.",
        502
      );
    }

    const profile = await profileResponse.json();

    if (
      !Number.isSafeInteger(profile.id) ||
      !profile.login
    ) {
      return jsonError(
        "GitHub returned an invalid account profile.",
        502
      );
    }

    // Create or update the NEXUS account.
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

    if (!user || !user.id) {
      throw new Error("NEXUS account creation failed.");
    }

    // Encrypt the GitHub access token.
    const encryptedAccessToken = await encryptToken(
      tokenData.access_token,
      env.TOKEN_ENCRYPTION_KEY
    );

    // Encrypt the refresh token when GitHub supplies one.
    const encryptedRefreshToken = tokenData.refresh_token
      ? await encryptToken(
          tokenData.refresh_token,
          env.TOKEN_ENCRYPTION_KEY
        )
      : null;

    const now = Math.floor(Date.now() / 1000);

    const accessExpiresAt =
      Number.isFinite(Number(tokenData.expires_in))
        ? now + Number(tokenData.expires_in)
        : null;

    const refreshExpiresAt =
      Number.isFinite(Number(tokenData.refresh_token_expires_in))
        ? now + Number(tokenData.refresh_token_expires_in)
        : null;

    // Store encrypted GitHub credentials in D1.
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

    // Create a secure NEXUS login session.
    const sessionBytes = crypto.getRandomValues(
      new Uint8Array(32)
    );

    const sessionToken = base64(sessionBytes)
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");

    const sessionHash = await sha256(sessionToken);
    const sessionExpiresAt = now + SESSION_DURATION;

    await env.DB.prepare(
      `INSERT INTO sessions (
        token_hash,
        user_id,
        expires_at
      )
      VALUES (?, ?, ?)`
    )
      .bind(
        sessionHash,
        user.id,
        sessionExpiresAt
      )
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
    // Never return private credentials or internal error details.
    return jsonError(
      "NEXUS encountered an internal error while completing login.",
      500
    );
  }
}
