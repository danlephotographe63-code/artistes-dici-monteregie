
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

export async function onRequestPost({ request, env }) {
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
    const donnees = await request.json();

    const id = Number(donnees.id);
    const statut = donnees.statut;

    if (!Number.isSafeInteger(id) || id <= 0) {
      return Response.json(
        { erreur: "Identifiant de photo invalide." },
        { status: 400 }
      );
    }

    if (!["Approuvée", "Refusée"].includes(statut)) {
      return Response.json(
        { erreur: "Décision de modération invalide." },
        { status: 400 }
      );
    }

    const photo = await env.DB.prepare(`
      SELECT id
      FROM photos_artistes
      WHERE id = ?
      LIMIT 1
    `).bind(id).first();

    if (!photo) {
      return Response.json(
        { erreur: "Photo introuvable." },
        { status: 404 }
      );
    }

    await env.DB.prepare(`
      UPDATE photos_artistes
      SET statut = ?,
          date_approbation = CASE
            WHEN ? = 'Approuvée' THEN CURRENT_TIMESTAMP
            ELSE NULL
          END
      WHERE id = ?
    `).bind(statut, statut, id).run();

    return Response.json({
      message: "Décision enregistrée.",
      id,
      statut
    });

  } catch (error) {
    return Response.json(
      { erreur: "Impossible de modérer cette photo." },
      { status: 500 }
    );
  }
}
