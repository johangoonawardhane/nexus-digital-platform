const API_VERSION = "2026-03-10";

function json(data, status = 200) {
  return Response.json(data, {
    status,
    headers: { "Cache-Control": "no-store" }
  });
}

function getCookie(request, name) {
  const cookies = request.headers.get("Cookie") || "";

  const item = cookies.split(";")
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

function decodeBase64(value) {
  return Uint8Array.from(
    atob(value),
    character => character.charCodeAt(0)
  );
}

function base64(bytes) {
  let binary = "";

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary);
}

async function getEncryptionKey(secret, usage) {
  if (!secret) {
    throw new Error("Encryption configuration is missing.");
  }

  const bytes = decodeBase64(secret);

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

async function decryptToken(value, secret) {
  const combined = decodeBase64(value);

  if (combined.length <= 12) {
    throw new Error("Invalid encrypted GitHub token.");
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

async function encryptToken(value, secret) {
  const key = await getEncryptionKey(secret, "encrypt");
  const iv = crypto.getRandomValues(new Uint8Array(12));

  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    new TextEncoder().encode(value)
  );

  const combined = new Uint8Array(12 + encrypted.byteLength);

  combined.set(iv);
  combined.set(new Uint8Array(encrypted), 12);

  return base64(combined);
}

class GitHubError extends Error {
  constructor(status, message, retryAfter = null) {
    super(message);
    this.status = status;
    this.retryAfter = retryAfter;
  }
}

async function githubRequest(token, path) {
  const response = await fetch(
    `https://api.github.com${path}`,
    {
      headers: {
        "Accept": "application/vnd.github+json",
        "Authorization": `Bearer ${token}`,
        "X-GitHub-Api-Version": API_VERSION,
        "User-Agent": "NEXUS-Website-Studio"
      }
    }
  );

  const text = await response.text();
  let data = {};

  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    throw new GitHubError(
      response.status,
      "GitHub returned an unreadable response."
    );
  }

  if (!response.ok) {
    const remaining = response.headers.get("X-RateLimit-Remaining");
    const retryAfter = response.headers.get("Retry-After");
    const reset = response.headers.get("X-RateLimit-Reset");

    if (response.status === 403 && remaining === "0") {
      throw new GitHubError(
        403,
        "GitHub's authenticated rate limit has been reached. Please wait before checking again.",
        retryAfter || reset
      );
    }

    throw new GitHubError(
      response.status,
      data.message || `GitHub returned HTTP ${response.status}.`
    );
  }

  return data;
}

async function getGitHubToken(env, userId) {
  const connection = await env.DB.prepare(
    `SELECT
      encrypted_access_token,
      encrypted_refresh_token,
      access_token_expires_at,
      refresh_token_expires_at
     FROM github_connections
     WHERE user_id = ?`
  )
    .bind(userId)
    .first();

  if (!connection) {
    throw new GitHubError(
      401,
      "Your GitHub account is not connected. Please sign in again."
    );
  }

  let accessToken = await decryptToken(
    connection.encrypted_access_token,
    env.TOKEN_ENCRYPTION_KEY
  );

  const now = Math.floor(Date.now() / 1000);

  if (
    !connection.access_token_expires_at ||
    connection.access_token_expires_at > now + 120
  ) {
    return accessToken;
  }

  if (
    !connection.encrypted_refresh_token ||
    (
      connection.refresh_token_expires_at &&
      connection.refresh_token_expires_at <= now
    )
  ) {
    throw new GitHubError(
      401,
      "Your GitHub connection has expired. Please sign in again."
    );
  }

  if (!env.GITHUB_CLIENT_ID || !env.GITHUB_CLIENT_SECRET) {
    throw new Error("GitHub OAuth configuration is missing.");
  }

  const refreshToken = await decryptToken(
    connection.encrypted_refresh_token,
    env.TOKEN_ENCRYPTION_KEY
  );

  const refreshResponse = await fetch(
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

  const refreshData = await refreshResponse.json();

  if (
    !refreshResponse.ok ||
    refreshData.error ||
    !refreshData.access_token
  ) {
    throw new GitHubError(
      401,
      "GitHub could not refresh your connection. Please sign in again."
    );
  }

  const encryptedAccess = await encryptToken(
    refreshData.access_token,
    env.TOKEN_ENCRYPTION_KEY
  );

  const encryptedRefresh = refreshData.refresh_token
    ? await encryptToken(
        refreshData.refresh_token,
        env.TOKEN_ENCRYPTION_KEY
      )
    : connection.encrypted_refresh_token;

  const accessExpiry = now + (
    Number.isFinite(Number(refreshData.expires_in))
      ? Number(refreshData.expires_in)
      : 28800
  );

  const refreshExpiry = refreshData.refresh_token_expires_in
    ? now + Number(refreshData.refresh_token_expires_in)
    : connection.refresh_token_expires_at;

  await env.DB.prepare(
    `UPDATE github_connections
     SET encrypted_access_token = ?,
         encrypted_refresh_token = ?,
         access_token_expires_at = ?,
         refresh_token_expires_at = ?,
         updated_at = CURRENT_TIMESTAMP
     WHERE user_id = ?`
  )
    .bind(
      encryptedAccess,
      encryptedRefresh,
      accessExpiry,
      refreshExpiry,
      userId
    )
    .run();

  return refreshData.access_token;
}

export async function onRequestGet({ request, env }) {
  try {
    // 1. Verify the NEXUS session.
    const sessionToken = getCookie(request, "nexus_session");

    if (!sessionToken) {
      return json({
        success: false,
        error: "Please sign in to NEXUS."
      }, 401);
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
      return json({
        success: false,
        error: "Your NEXUS session has expired."
      }, 401);
    }

    // 2. Find the user's own project.
    const url = new URL(request.url);
    const projectId = url.searchParams.get("projectId");

    if (
      !projectId ||
      !/^[0-9a-f-]{36}$/i.test(projectId)
    ) {
      return json({
        success: false,
        error: "Invalid project ID."
      }, 400);
    }

    const project = await env.DB.prepare(
      `SELECT
        id,
        name,
        repository_owner,
        repository_name,
        repository_url,
        pages_url
       FROM projects
       WHERE id = ? AND user_id = ?`
    )
      .bind(projectId, session.user_id)
      .first();

    if (!project) {
      return json({
        success: false,
        error: "Project not found."
      }, 404);
    }

    if (!project.repository_owner || !project.repository_name) {
      return json({
        success: false,
        error: "No GitHub repository is linked to this project."
      }, 409);
    }

    // 3. Retrieve the encrypted, authenticated GitHub token.
    const token = await getGitHubToken(env, session.user_id);

    const owner = encodeURIComponent(project.repository_owner);
    const repo = encodeURIComponent(project.repository_name);
    const base = `/repos/${owner}/${repo}`;

    const repositoryUrl =
      project.repository_url ||
      `https://github.com/${owner}/${repo}`;

    const fallbackLiveUrl =
      `https://${project.repository_owner}.github.io/${project.repository_name}/`;

    // 4. Check the actual Pages configuration.
    let pageInfo;

    try {
      pageInfo = await githubRequest(token, `${base}/pages`);
    } catch (error) {
      if (error.status === 404) {
        return json({
          success: true,
          status: "building",
          message: "GitHub Pages is not ready yet. Check again shortly.",
          liveUrl: fallbackLiveUrl,
          repositoryUrl,
          actionsUrl: `${repositoryUrl}/actions`,
          pagesSettingsUrl: `${repositoryUrl}/settings/pages`
        });
      }

      throw error;
    }

    // 5. Check the actual latest GitHub Pages build.
    let build;

    try {
      build = await githubRequest(
        token,
        `${base}/pages/builds/latest`
      );
    } catch (error) {
      if (error.status === 404) {
        return json({
          success: true,
          status: "building",
          message: "Pages is configured. GitHub is preparing the first build.",
          liveUrl: pageInfo.html_url || fallbackLiveUrl,
          repositoryUrl,
          actionsUrl: `${repositoryUrl}/actions`,
          pagesSettingsUrl: `${repositoryUrl}/settings/pages`
        });
      }

      throw error;
    }

    const githubStatus = String(
      build.status || "building"
    ).toLowerCase();

    let status = "building";
    let message = "GitHub is building your website.";

    if (githubStatus === "built") {
      status = "built";
      message = "Success! GitHub confirms your website was built.";
    } else if (githubStatus === "errored") {
      status = "errored";
      message =
        build.error?.message ||
        "GitHub reported a website build failure.";
    } else if (githubStatus === "queued") {
      message = "Your website is queued for deployment.";
    }

    const liveUrl = pageInfo.html_url || fallbackLiveUrl;

    // 6. Save the actual deployment result in D1.
    await env.DB.prepare(
      `UPDATE projects
       SET pages_url = ?,
           deployment_status = ?,
           updated_at = CURRENT_TIMESTAMP
       WHERE id = ? AND user_id = ?`
    )
      .bind(liveUrl, status, projectId, session.user_id)
      .run();

    // 7. Return real GitHub links to NEXUS.
    return json({
      success: true,
      status,
      message,
      liveUrl,
      repositoryUrl,
      actionsUrl: `${repositoryUrl}/actions`,
      pagesSettingsUrl: `${repositoryUrl}/settings/pages`,
      buildUrl: build.url || null,
      buildUpdatedAt: build.updated_at || null,
      checkedAt: new Date().toISOString()
    });

  } catch (error) {
    if (error.status === 401) {
      return json({
        success: false,
        error: error.message,
        reconnect: true
      }, 401);
    }

    return json({
      success: false,
      error: error instanceof GitHubError
        ? error.message
        : "NEXUS could not check the GitHub deployment."
    }, error.status === 403 ? 403 : 502);
  }
}
