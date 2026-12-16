
async function verifierSession(request, secret) {
  const cookies = request.headers.get("Cookie") || "";
  const match = cookies.match(/(?:^|;\s*)admin_session=([^;]+)/);

  if (!match) return false;

  try {
    const [expiration, signature] =
      decodeURIComponent(match[1]).split(".");

    if (
      !expiration ||
      !signature ||
      !Number.isFinite(Number(expiration)) ||
      Date.now() > Number(expiration)
    ) {
      return false;
    }

    const encoder = new TextEncoder();

    const key = await crypto.subtle.importKey(
      "raw",
      encoder.encode(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"]
    );

    const base64 = signature.replace(/-/g, "+").replace(/_/g, "/");
    const padded = base64 + "=".repeat((4 - base64.length % 4) % 4);
    const bytes = Uint8Array.from(
      atob(padded),
      c => c.charCodeAt(0)
    );

    return await crypto.subtle.verify(
      "HMAC",
      key,
      bytes,
      encoder.encode(expiration)
    );
  } catch {
    return false;
  }
}

export async function onRequestGet({ request, env }) {
  if (!env.ADMIN_PASSWORD || !env.DB) {
    return Response.json(
      { erreur: "Configuration administrateur manquante." },
      { status: 500 }
    );
  }

  if (!(await verifierSession(request, env.ADMIN_PASSWORD))) {
    return Response.json(
      { erreur: "Accès refusé." },
      { status: 401 }
    );
  }

  try {
    const result = await env.DB.prepare(`
      SELECT
        c.id,
        c.nom,
        c.courriel,
        c.discipline,
        c.municipalite,
        c.presentation,
        c.site_web,
        c.description_oeuvres,
        c.contact_public,
        c.statut,
        c.date_reception,
        (
          SELECT a.id
          FROM artistes a
          WHERE a.candidature_id = c.id
          ORDER BY a.id ASC
          LIMIT 1
        ) AS artiste_id,
        (
          SELECT a.statut
          FROM artistes a
          WHERE a.candidature_id = c.id
          ORDER BY a.id ASC
          LIMIT 1
        ) AS statut_profil
      FROM candidatures c
      ORDER BY c.id DESC
    `).all();

    return Response.json(result.results || []);

  } catch (error) {
    return Response.json(
      { erreur: "Erreur de lecture des candidatures." },
      { status: 500 }
    );
  }
}
