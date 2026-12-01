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

async function githubPublicRequest(path) {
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
    data = {};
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
        error: "This project has not been published yet.",
        status: "draft"
      }, 400);
    }

    const owner = encodeURIComponent(project.repository_owner);
    const repo = encodeURIComponent(project.repository_name);
    const base = `/repos/${owner}/${repo}`;

    let pageInfo = null;
    let buildInfo = null;

    try {
      pageInfo = await githubPublicRequest(`${base}/pages`);
    } catch (error) {
      if (error.status !== 404) throw error;
    }

    if (!pageInfo) {
      return json({
        success: true,
        status: "building",
        message: "GitHub Pages is being prepared.",
        liveUrl: project.pages_url,
        repositoryUrl: project.repository_url,
        actionsUrl: `${project.repository_url}/actions`,
        pagesSettingsUrl: `${project.repository_url}/settings/pages`
      });
    }

    try {
      buildInfo = await githubPublicRequest(
        `${base}/pages/builds/latest`
      );
    } catch (error) {
      if (error.status !== 404) throw error;
    }

    const buildStatus = String(
      buildInfo?.status || pageInfo.status || "building"
    ).toLowerCase();

    let status = "building";
    let message = "GitHub Pages is preparing your website.";

    if (buildStatus === "built") {
      status = "built";
      message = "GitHub Pages reports that the latest build succeeded.";
    } else if (buildStatus === "errored") {
      status = "errored";
      message =
        buildInfo?.error?.message ||
        "GitHub reported a deployment error.";
    } else if (buildStatus === "queued") {
      message = "Your website is queued for deployment.";
    } else {
      message = `GitHub Pages reports: ${buildStatus}.`;
    }

    const liveUrl =
      pageInfo.html_url ||
      project.pages_url;

    await env.DB.prepare(
      `UPDATE projects
       SET pages_url = ?,
           deployment_status = ?,
           updated_at = CURRENT_TIMESTAMP
       WHERE id = ? AND user_id = ?`
    )
      .bind(
        liveUrl,
        status,
        projectId,
        session.user_id
      )
      .run();

    return json({
      success: true,
      status,
      message,
      liveUrl,
      repositoryUrl: project.repository_url,
      actionsUrl: `${project.repository_url}/actions`,
      pagesSettingsUrl: `${project.repository_url}/settings/pages`,
      checkedAt: new Date().toISOString()
    });

  } catch (error) {
    return json({
      success: false,
      error: "NEXUS could not check the GitHub deployment status."
    }, 500);
  }
}
