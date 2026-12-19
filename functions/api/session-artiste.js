
async function hasherSHA256(valeur) {
  const resultat = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(valeur)
  );

  return Array.from(new Uint8Array(resultat))
    .map(octet => octet.toString(16).padStart(2, "0"))
    .join("");
}

export async function onRequestGet({ request, env }) {
  try {
    if (!env.DB) {
      return Response.json(
        { erreur: "Service indisponible." },
        { status: 500 }
      );
    }

    const cookies = request.headers.get("Cookie") || "";
    const correspondance = cookies.match(
      /(?:^|;\s*)artiste_session=([^;]+)/
    );

    if (!correspondance) {
      return Response.json(
        { erreur: "Connexion requise." },
        { status: 401 }
      );
    }

    const token = decodeURIComponent(correspondance[1]);

    if (!/^[a-f0-9]{64}$/i.test(token)) {
      return Response.json(
        { erreur: "Session invalide." },
        { status: 401 }
      );
    }

    const tokenHash = await hasherSHA256(token);

    const session = await env.DB.prepare(`
      SELECT id, artiste_id
      FROM sessions_artistes
      WHERE token_hash = ?
        AND revoquee = 0
        AND julianday(date_expiration) > julianday('now')
      LIMIT 1
    `).bind(tokenHash).first();

    if (!session || !session.artiste_id) {
      return Response.json(
        { erreur: "Session expirée ou invalide." },
        { status: 401 }
      );
    }

    const artiste = await env.DB.prepare(`
      SELECT
        a.id,
        a.nom,
        a.discipline,
        a.municipalite,
        a.presentation,
        a.site_web,
        a.description_oeuvres,
        a.contact_public,
        a.facebook,
        a.instagram,
        a.tiktok,
        a.liens_publics_autorises
      FROM artistes a
      INNER JOIN candidatures c
        ON c.id = a.candidature_id
      WHERE a.id = ?
        AND LOWER(TRIM(a.statut)) = 'publie'
        AND LOWER(TRIM(c.statut)) = 'acceptée'
      LIMIT 1
    `).bind(session.artiste_id).first();

    if (!artiste) {
      return Response.json(
        { erreur: "Profil artiste introuvable ou non admissible." },
        { status: 404 }
      );
    }

    await env.DB.prepare(`
      UPDATE sessions_artistes
      SET date_derniere_activite = CURRENT_TIMESTAMP
      WHERE id = ?
    `).bind(session.id).run();

    return Response.json(
      { artiste },
      {
        headers: {
          "Cache-Control": "no-store"
        }
      }
    );

  } catch (error) {
    return Response.json(
      { erreur: "Impossible de vérifier votre session." },
      { status: 500 }
    );
  }
}
