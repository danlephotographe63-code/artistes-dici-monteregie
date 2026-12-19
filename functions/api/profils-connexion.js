
async function hasherSHA256(valeur) {
  const resultat = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(valeur)
  );

  return Array.from(new Uint8Array(resultat))
    .map(octet => octet.toString(16).padStart(2, "0"))
    .join("");
}

export async function onRequestPost({ request, env }) {
  try {
    if (!env.DB) {
      return Response.json(
        { erreur: "Service indisponible." },
        { status: 500 }
      );
    }

    const donnees = await request.json();
    const token = typeof donnees.token === "string"
      ? donnees.token.trim()
      : "";

    if (!/^[a-f0-9]{64}$/i.test(token)) {
      return Response.json(
        { erreur: "Lien invalide." },
        { status: 400 }
      );
    }

    const tokenHash = await hasherSHA256(token);

    const connexion = await env.DB.prepare(`
      SELECT id, courriel
      FROM connexions_artistes
      WHERE token_hash = ?
        AND date_utilisation IS NULL
        AND julianday(date_expiration) > julianday('now')
      LIMIT 1
    `).bind(tokenHash).first();

    if (!connexion) {
      return Response.json(
        { erreur: "Lien expiré ou déjà utilisé." },
        { status: 401 }
      );
    }

    const result = await env.DB.prepare(`
      SELECT
        a.id,
        a.nom,
        a.discipline,
        a.municipalite
      FROM artistes a
      INNER JOIN candidatures c
        ON c.id = a.candidature_id
      WHERE LOWER(TRIM(c.courriel)) = LOWER(TRIM(?))
        AND LOWER(TRIM(a.statut)) = 'publie'
        AND LOWER(TRIM(c.statut)) = 'acceptée'
      ORDER BY a.nom ASC
    `).bind(connexion.courriel).all();

    return Response.json(
      {
        profils: result.results || []
      },
      {
        headers: {
          "Cache-Control": "no-store"
        }
      }
    );

  } catch (error) {
    return Response.json(
      { erreur: "Impossible de récupérer les profils." },
      { status: 500 }
    );
  }
}
