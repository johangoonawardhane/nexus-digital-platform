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

async function getEncryptionKey(secret, usage) {
  const bytes = Uint8Array.from(
    atob(secret),
    character => character.charCodeAt(0)
  );

  if (bytes.length !== 32) {
    throw new Error("Invalid encryption key.");
  }

  return crypto.subtle.importKey(
    "raw",
    bytes,
    { name: "AES-GCM" },
    false,
    [usage]
  );
}

async function decryptToken(encryptedValue, secret) {
  const combined = Uint8Array.from(
    atob(encryptedValue),
    character => character.charCodeAt(0)
  );

  if (combined.length <= 12) {
    throw new Error("Invalid encrypted token.");
  }

  const iv = combined.slice(0, 12);
  const ciphertext = combined.slice(12);
  const key = await getEncryptionKey(secret, "decrypt");

  const decrypted = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv },
    key,
    ciphertext
  );

  return new TextDecoder().decode(decrypted);
}

async function encryptToken(token, secret) {
  const key = await getEncryptionKey(secret, "encrypt");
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

export async function onRequestPost({ request, env }) {
  try {
    // Only accept requests from this NEXUS website.
    const origin = request.headers.get("Origin");
    const requestOrigin = new URL(request.url).origin;

    if (origin && origin !== requestOrigin) {
      return Response.json(
        { error: "Request origin not allowed." },
        { status: 403 }
      );
    }

    const sessionToken = getCookie(request, "nexus_session");

    if (!sessionToken) {
      return Response.json(
        { error: "Please sign in again.", reconnect: true },
        { status: 401 }
      );
    }

    const sessionHash = await sha256(sessionToken);
    const now = Math.floor(Date.now() / 1000);

    const session = await env.DB.prepare(
      `SELECT user_id
       FROM sessions
       WHERE token_hash = ?
       AND expires_at > ?`
    )
      .bind(sessionHash, now)
      .first();

    if (!session) {
      return Response.json(
        { error: "Your NEXUS session has expired.", reconnect: true },
        { status: 401 }
      );
    }

    const connection = await env.DB.prepare(
      `SELECT
        encrypted_access_token,
        encrypted_refresh_token,
        access_token_expires_at,
        refresh_token_expires_at
       FROM github_connections
       WHERE user_id = ?`
    )
      .bind(session.user_id)
      .first();

    if (!connection) {
      return Response.json(
        { error: "Reconnect your GitHub account.", reconnect: true },
        { status: 401 }
      );
    }

    // Do not rotate a token while the current one is still valid.
    if (
      connection.access_token_expires_at &&
      connection.access_token_expires_at > now + 120
    ) {
      return Response.json({
        success: true,
        refreshed: false,
        message: "Your GitHub connection is already up to date."
      });
    }

    if (
      !connection.encrypted_refresh_token ||
      (
        connection.refresh_token_expires_at &&
        connection.refresh_token_expires_at <= now
      )
    ) {
      return Response.json(
        {
          error: "Your GitHub connection needs to be renewed. Please connect GitHub again.",
          reconnect: true
        },
        { status: 401 }
      );
    }

    if (
      !env.GITHUB_CLIENT_ID ||
      !env.GITHUB_CLIENT_SECRET ||
      !env.TOKEN_ENCRYPTION_KEY
    ) {
      throw new Error("Authentication configuration is incomplete.");
    }

    const refreshToken = await decryptToken(
      connection.encrypted_refresh_token,
      env.TOKEN_ENCRYPTION_KEY
    );

    // Ask GitHub for a replacement access token and refresh token.
    const response = await fetch(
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
          grant_type: "refresh_token",
          refresh_token: refreshToken
        })
      }
    );

    const data = await response.json();

    if (!response.ok || data.error || !data.access_token) {
      return Response.json(
        {
          error: "GitHub could not refresh your connection. Please connect GitHub again.",
          reconnect: true
        },
        { status: 401 }
      );
    }

    const newEncryptedAccessToken = await encryptToken(
      data.access_token,
      env.TOKEN_ENCRYPTION_KEY
    );

    const newEncryptedRefreshToken = data.refresh_token
      ? await encryptToken(
          data.refresh_token,
          env.TOKEN_ENCRYPTION_KEY
        )
      : connection.encrypted_refresh_token;

    const accessExpiresAt = now + (
      Number.isFinite(Number(data.expires_in))
        ? Number(data.expires_in)
        : 28800
    );

    const refreshExpiresAt = data.refresh_token_expires_in
      ? now + Number(data.refresh_token_expires_in)
      : connection.refresh_token_expires_at;

    await env.DB.prepare(
      `UPDATE github_connections
       SET
         encrypted_access_token = ?,
         encrypted_refresh_token = ?,
         access_token_expires_at = ?,
         refresh_token_expires_at = ?,
         updated_at = CURRENT_TIMESTAMP
       WHERE user_id = ?`
    )
      .bind(
        newEncryptedAccessToken,
        newEncryptedRefreshToken,
        accessExpiresAt,
        refreshExpiresAt,
        session.user_id
      )
      .run();

    return Response.json(
      {
        success: true,
        refreshed: true,
        message: "Your GitHub connection has been refreshed.",
        accessTokenExpiresAt: accessExpiresAt
      },
      { headers: { "Cache-Control": "no-store" } }
    );

  } catch (error) {
    return Response.json(
      { error: "Unable to refresh your GitHub connection." },
      { status: 500, headers: { "Cache-Control": "no-store" } }
    );
  }
}
