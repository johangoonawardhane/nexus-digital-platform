const API_VERSION = "2026-03-10";
const SESSION_COOKIE = "nexus_session";

function json(data, status = 200) {
  return Response.json(data, {
    status,
    headers: { "Cache-Control": "no-store" }
  });
}

function getCookie(request, name) {
  const cookies = request.headers.get("Cookie") || "";
  const item = cookies.split(";").map(v => v.trim())
    .find(v => v.startsWith(`${name}=`));
  return item ? item.slice(name.length + 1) : null;
}

async function sha256(value) {
  const data = new TextEncoder().encode(value);
  const hash = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(hash), b =>
    b.toString(16).padStart(2, "0")
  ).join("");
}

function encodeBase64(value) {
  const bytes = new TextEncoder().encode(value);
  let binary = "";

  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }

  return btoa(binary);
}

function decodeBase64(value) {
  return Uint8Array.from(
    atob(value),
    c => c.charCodeAt(0)
  );
}

function base64(bytes) {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

async function encryptionKey(secret, usage) {
  const bytes = decodeBase64(secret);

  if (bytes.length !== 32) {
    throw new Error("The encryption key is invalid.");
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
    throw new Error("Stored GitHub token is invalid.");
  }

  const iv = combined.slice(0, 12);
  const ciphertext = combined.slice(12);
  const key = await encryptionKey(secret, "decrypt");

  const decrypted = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv },
    key,
    ciphertext
  );

  return new TextDecoder().decode(decrypted);
}

async function encryptToken(value, secret) {
  const key = await encryptionKey(secret, "encrypt");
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
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

async function githubRequest(token, path, options = {}) {
  const headers = {
    "Accept": "application/vnd.github+json",
    "Authorization": `Bearer ${token}`,
    "X-GitHub-Api-Version": API_VERSION,
    "User-Agent": "NEXUS-Website-Studio"
  };

  const fetchOptions = {
    method: options.method || "GET",
    headers
  };

  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
    fetchOptions.body = JSON.stringify(options.body);
  }

  const response = await fetch(
    `https://api.github.com${path}`,
    fetchOptions
  );

  const raw = await response.text();
  let data = {};

  try {
    data = raw ? JSON.parse(raw) : {};
  } catch {
    data = {};
  }

  if (!response.ok) {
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
  ).bind(userId).first();

  if (!connection) {
    throw new GitHubError(
      401,
      "Your GitHub account is not connected. Please sign in with GitHub again."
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
      "Your GitHub connection has expired. Please connect GitHub again."
    );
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

  const newAccess = await encryptToken(
    refreshData.access_token,
    env.TOKEN_ENCRYPTION_KEY
  );

  const newRefresh = refreshData.refresh_token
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
  ).bind(
    newAccess,
    newRefresh,
    accessExpiry,
    refreshExpiry,
    userId
  ).run();

  return refreshData.access_token;
}

function slugify(value) {
  const slug = value.toLowerCase()
    .normalize("NFKD")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 55);

  return slug || "nexus-website";
}

async function ensureMainBranch(token, owner, repo, defaultBranch) {
  if (defaultBranch === "main") return;

  const base = `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`;

  let mainExists = true;

  try {
    await githubRequest(
      token,
      `${base}/git/ref/heads/main`
    );
  } catch (error) {
    if (error.status !== 404) throw error;
    mainExists = false;
  }

  if (!mainExists) {
    const source = await githubRequest(
      token,
      `${base}/git/ref/heads/${encodeURIComponent(defaultBranch)}`
    );

    await githubRequest(token, `${base}/git/refs`, {
      method: "POST",
      body: {
        ref: "refs/heads/main",
        sha: source.object.sha
      }
    });
  }

  await githubRequest(token, base, {
    method: "PATCH",
    body: { default_branch: "main" }
  });
}

export async function onRequestPost({ request, env }) {
  let userId = null;
  let projectId = null;
  let stage = "checking_session";
  let owner = null;
  let repoName = null;

  try {
    const origin = request.headers.get("Origin");

    if (origin && origin !== new URL(request.url).origin) {
      return json({ success: false, error: "Request origin not allowed." }, 403);
    }

    const sessionToken = getCookie(request, SESSION_COOKIE);

    if (!sessionToken) {
      return json({ success: false, error: "Please sign in to NEXUS." }, 401);
    }

    const sessionHash = await sha256(sessionToken);
    const now = Math.floor(Date.now() / 1000);

    const session = await env.DB.prepare(
      `SELECT users.id, users.github_login
       FROM sessions
       JOIN users ON users.id = sessions.user_id
       WHERE sessions.token_hash = ?
         AND sessions.expires_at > ?`
    ).bind(sessionHash, now).first();

    if (!session) {
      return json({ success: false, error: "Your NEXUS session has expired." }, 401);
    }

    userId = session.id;

    const length = Number(request.headers.get("Content-Length") || 0);

    if (length > 2000) {
      return json({ success: false, error: "Invalid request size." }, 413);
    }

    const body = await request.json();
    projectId = body.projectId;

    if (
      typeof projectId !== "string" ||
      !/^[0-9a-f-]{36}$/i.test(projectId)
    ) {
      return json({ success: false, error: "Invalid project ID." }, 400);
    }

    const project = await env.DB.prepare(
      `SELECT id, name, html, repository_owner,
              repository_name, repository_url, pages_url
       FROM projects
       WHERE id = ? AND user_id = ?`
    ).bind(projectId, userId).first();

    if (!project) {
      return json({ success: false, error: "Project not found." }, 404);
    }

    if (
      typeof project.html !== "string" ||
      !project.html.trim() ||
      new TextEncoder().encode(project.html).length > 900000
    ) {
      return json({
        success: false,
        error: "Your website needs valid HTML and must be under 900 KB."
      }, 400);
    }

    stage = "checking_github_connection";

    const token = await getGitHubToken(env, userId);

    const profile = await githubRequest(token, "/user");
    owner = profile.login;

    if (!owner) {
      throw new Error("GitHub did not return your username.");
    }

    const repoBase =
      `/repos/${encodeURIComponent(owner)}/`;

    stage = "creating_repository";

    let repository;

    if (project.repository_name) {
      if (
        project.repository_owner &&
        project.repository_owner.toLowerCase() !== owner.toLowerCase()
      ) {
        throw new GitHubError(
          403,
          "This project is linked to a different GitHub account."
        );
      }

      repoName = project.repository_name;

      repository = await githubRequest(
        token,
        repoBase + encodeURIComponent(repoName)
      );
    } else {
      repoName = `${slugify(project.name)}-${project.id.replace(/-/g, "").slice(0, 8)}`;

      repository = await githubRequest(token, "/user/repos", {
        method: "POST",
        body: {
          name: repoName,
          description: `Website created and published with NEXUS.`,
          private: false,
          auto_init: true,
          has_issues: false,
          has_projects: false,
          has_wiki: false
        }
      });
    }

    if (repository.private) {
      throw new GitHubError(
        400,
        "This publishing repository is private. NEXUS uses public repositories for GitHub Free Pages."
      );
    }

    repoName = repository.name;

    const repositoryUrl =
      repository.html_url ||
      `https://github.com/${owner}/${repoName}`;

    const fallbackPagesUrl =
      `https://${owner}.github.io/${repoName}/`;

    await env.DB.prepare(
      `UPDATE projects
       SET repository_owner = ?,
           repository_name = ?,
           repository_url = ?,
           pages_url = ?,
           deployment_status = 'repository_created',
           updated_at = CURRENT_TIMESTAMP
       WHERE id = ? AND user_id = ?`
    ).bind(
      owner,
      repoName,
      repositoryUrl,
      fallbackPagesUrl,
      projectId,
      userId
    ).run();

    stage = "preparing_main_branch";

    await ensureMainBranch(
      token,
      owner,
      repoName,
      repository.default_branch || "main"
    );

    const repoPath =
      `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repoName)}`;

    stage = "uploading_website";

    let existingFile = null;

    try {
      existingFile = await githubRequest(
        token,
        `${repoPath}/contents/index.html?ref=main`
      );
    } catch (error) {
      if (error.status !== 404) throw error;
    }

    const fileBody = {
      message: `Publish ${project.name} with NEXUS`,
      content: encodeBase64(project.html),
      branch: "main"
    };

    if (existingFile?.sha) {
      fileBody.sha = existingFile.sha;
    }

    await githubRequest(
      token,
      `${repoPath}/contents/index.html`,
      {
        method: "PUT",
        body: fileBody
      }
    );

    stage = "configuring_pages";

    const source = {
      build_type: "legacy",
      source: {
        branch: "main",
        path: "/"
      }
    };

    let pagesInfo = null;

    try {
      pagesInfo = await githubRequest(token, `${repoPath}/pages`);
    } catch (error) {
      if (error.status !== 404) throw error;
    }

    if (pagesInfo) {
      await githubRequest(token, `${repoPath}/pages`, {
        method: "PUT",
        body: source
      });
    } else {
      try {
        pagesInfo = await githubRequest(token, `${repoPath}/pages`, {
          method: "POST",
          body: source
        });
      } catch (error) {
        if (error.status !== 409 && error.status !== 422) throw error;

        await githubRequest(token, `${repoPath}/pages`, {
          method: "PUT",
          body: source
        });
      }
    }

    const liveUrl =
      (pagesInfo && pagesInfo.html_url) ||
      fallbackPagesUrl;

    await env.DB.prepare(
      `UPDATE projects
       SET pages_url = ?,
           deployment_status = 'building',
           updated_at = CURRENT_TIMESTAMP
       WHERE id = ? AND user_id = ?`
    ).bind(liveUrl, projectId, userId).run();

    return json({
      success: true,
      stage: "deployment_started",
      status: "building",
      branch: "main",
      directory: "/",
      repositoryUrl,
      liveUrl,
      actionsUrl: `${repositoryUrl}/actions`,
      pagesSettingsUrl: `${repositoryUrl}/settings/pages`,
      projectId
    });

  } catch (error) {
    if (userId && projectId && owner && repoName) {
      try {
        await env.DB.prepare(
          `UPDATE projects
           SET deployment_status = ?,
               updated_at = CURRENT_TIMESTAMP
           WHERE id = ? AND user_id = ?`
        ).bind(
          stage === "configuring_pages" ? "pages_setup_failed" : "publish_failed",
          projectId,
          userId
        ).run();
      } catch {
        // Keep the original publishing error.
      }
    }

    let message = "NEXUS could not complete publishing.";

    if (error instanceof GitHubError) {
      if (error.status === 401) {
        message = "Your GitHub authorisation has expired. Please connect GitHub again.";
      } else if (error.status === 403) {
        message = "GitHub denied this action. Check Repository creation, Contents, Pages and Administration permissions, then reconnect GitHub.";
      } else if (error.status === 422) {
        message = "GitHub rejected the repository or publishing configuration: " + error.message;
      } else {
        message = error.message;
      }
    }

    return json({
      success: false,
      stage,
      error: message,
      repositoryUrl: owner && repoName
        ? `https://github.com/${owner}/${repoName}`
        : null
    }, error.status || 500);
  }
}
