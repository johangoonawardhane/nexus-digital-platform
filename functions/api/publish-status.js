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

async function githubGet(path) {
  const response = await fetch(
    `https://api.github.com${path}`,
    {
      headers: {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2026-03-10",
        "User-Agent": "NEXUS-Website-Studio"
      }
    }
  );

  const text = await response.text();
  let data = {};

  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    throw new Error("GitHub returned an unreadable response.");
  }

  if (!response.ok) {
    const error = new Error(
      data.message || `GitHub returned HTTP ${response.status}.`
    );
    error.status = response.status;
    throw error;
  }

  return data;
}

export async function onRequestGet({ request, env }) {
  try {
    // Verify the NEXUS browser session.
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
        error: "Your NEXUS session has expired. Please sign in again."
      }, 401);
    }

    // Find the requested project belonging to this user.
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
        status: "failed",
        error: "No GitHub repository is linked to this project yet."
      }, 409);
    }

    const owner = encodeURIComponent(project.repository_owner);
    const repo = encodeURIComponent(project.repository_name);

    const repositoryUrl =
      project.repository_url ||
      `https://github.com/${owner}/${repo}`;

    const liveUrl =
      project.pages_url ||
      `https://${project.repository_owner}.github.io/${project.repository_name}/`;

    const actionsUrl = `${repositoryUrl}/actions`;
    const pagesSettingsUrl = `${repositoryUrl}/settings/pages`;

    const base = `/repos/${owner}/${repo}`;

    // Check that GitHub Pages exists.
    try {
      await githubGet(`${base}/pages`);
    } catch (error) {
      if (error.status === 404) {
        await env.DB.prepare(
          `UPDATE projects
           SET deployment_status = 'pages_not_configured',
               updated_at = CURRENT_TIMESTAMP
           WHERE id = ? AND user_id = ?`
        )
          .bind(projectId, session.user_id)
          .run();

        return json({
          success: true,
          status: "errored",
          message: "GitHub Pages is not configured for this repository yet.",
          liveUrl,
          repositoryUrl,
          actionsUrl,
          pagesSettingsUrl
        });
      }

      throw error;
    }

    // Read the actual latest GitHub Pages build.
    let build;

    try {
      build = await githubGet(`${base}/pages/builds/latest`);
    } catch (error) {
      if (error.status === 404) {
        await env.DB.prepare(
          `UPDATE projects
           SET deployment_status = 'building',
               updated_at = CURRENT_TIMESTAMP
           WHERE id = ? AND user_id = ?`
        )
          .bind(projectId, session.user_id)
          .run();

        return json({
          success: true,
          status: "building",
          message: "GitHub Pages is configured. GitHub has not reported a completed build yet.",
          liveUrl,
          repositoryUrl,
          actionsUrl,
          pagesSettingsUrl
        });
      }

      throw error;
    }

    const githubStatus = String(build.status || "").toLowerCase();

    let status = "building";
    let message = "GitHub is preparing your website.";

    if (githubStatus === "built") {
      status = "built";
      message = "Success! GitHub confirms that your website has been built.";
    } else if (githubStatus === "errored") {
      status = "errored";
      message =
        build.error?.message ||
        "GitHub reported a problem building your website.";
    } else if (githubStatus === "queued") {
      message = "Your website is queued for deployment.";
    } else if (githubStatus === "building") {
      message = "GitHub is currently building your website.";
    } else {
      message = `GitHub build status: ${githubStatus || "waiting"}.`;
    }

    // Save the real status in the NEXUS database.
    await env.DB.prepare(
      `UPDATE projects
       SET pages_url = ?,
           deployment_status = ?,
           updated_at = CURRENT_TIMESTAMP
       WHERE id = ? AND user_id = ?`
    )
      .bind(status === "built" ? liveUrl : liveUrl,
            status,
            projectId,
            session.user_id)
      .run();

    return json({
      success: true,
      status,
      message,
      liveUrl,
      repositoryUrl,
      actionsUrl,
      pagesSettingsUrl,
      buildUrl: build.url || null,
      buildUpdatedAt: build.updated_at || null,
      checkedAt: new Date().toISOString()
    });

  } catch (error) {
    return json({
      success: false,
      error: "Unable to check GitHub deployment: " + error.message
    }, 502);
  }
}
