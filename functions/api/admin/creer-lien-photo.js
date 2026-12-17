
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

async function calculerHash(token) {
  const donnees = new TextEncoder().encode(token);
  const hash = await crypto.subtle.digest("SHA-256", donnees);

  return Array.from(new Uint8Array(hash))
    .map(octet => octet.toString(16).padStart(2, "0"))
    .join("");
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
    const artisteId = Number(donnees.id);

    if (!Number.isSafeInteger(artisteId) || artisteId < 1) {
      return Response.json(
        { erreur: "Identifiant d'artiste invalide." },
        { status: 400 }
      );
    }

    if ([1, 3].includes(artisteId)) {
      return Response.json(
        { erreur: "Ce profil est protégé." },
        { status: 403 }
      );
    }

    const artiste = await env.DB.prepare(`
      SELECT id, candidature_id
      FROM artistes
      WHERE id = ?
        AND statut = 'Publie'
        AND candidature_id IS NOT NULL
      LIMIT 1
    `).bind(artisteId).first();

    if (!artiste) {
      return Response.json(
        { erreur: "Artiste publié introuvable." },
        { status: 404 }
      );
    }

    const octets = new Uint8Array(32);
    crypto.getRandomValues(octets);

    const token = Array.from(octets)
      .map(octet => octet.toString(16).padStart(2, "0"))
      .join("");

    const hash = await calculerHash(token);

    await env.DB.prepare(`
      UPDATE liens_photos_artistes
      SET revoque = 1
      WHERE artiste_id = ?
        AND date_utilisation IS NULL
        AND revoque = 0
    `).bind(artisteId).run();

    await env.DB.prepare(`
      INSERT INTO liens_photos_artistes (
        artiste_id,
        candidature_id,
        token_hash,
        date_expiration
      )
      VALUES (?, ?, ?, datetime('now', '+7 days'))
    `).bind(
      artiste.id,
      artiste.candidature_id,
      hash
    ).run();

    return Response.json({
      message: "Lien privé créé avec succès.",
      lien: `/ajouter-photos.html?token=${token}`,
      expiration: "7 jours"
    });

  } catch (error) {
    return Response.json(
      { erreur: "Impossible de créer le lien privé." },
      { status: 500 }
    );
  }
}
