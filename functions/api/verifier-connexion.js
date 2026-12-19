
async function hasherSHA256(valeur) {
  const resultat = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(valeur)
  );

  return Array.from(new Uint8Array(resultat))
    .map(octet => octet.toString(16).padStart(2, "0"))
    .join("");
}

function creerJeton() {
  const octets = new Uint8Array(32);
  crypto.getRandomValues(octets);

  return Array.from(octets)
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
    const artisteId = Number(donnees.artisteId);

    if (
      !/^[a-f0-9]{64}$/i.test(token) ||
      !Number.isSafeInteger(artisteId) ||
      artisteId <= 0
    ) {
      return Response.json(
        { erreur: "Lien ou profil invalide." },
        { status: 400 }
      );
    }

    const tokenHash = await hasherSHA256(token);

    // Vérifier le lien magique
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
        { erreur: "Ce lien est invalide, expiré ou déjà utilisé." },
        { status: 401 }
      );
    }

    // Vérifier que le profil choisi appartient à cette adresse
    const artiste = await env.DB.prepare(`
      SELECT a.id
      FROM artistes a
      INNER JOIN candidatures c
        ON c.id = a.candidature_id
      WHERE a.id = ?
        AND LOWER(TRIM(c.courriel)) = LOWER(TRIM(?))
        AND LOWER(TRIM(a.statut)) = 'publie'
        AND LOWER(TRIM(c.statut)) = 'acceptée'
      LIMIT 1
    `).bind(artisteId, connexion.courriel).first();

    if (!artiste) {
      return Response.json(
        { erreur: "Ce profil n'est pas autorisé pour cette adresse." },
        { status: 403 }
      );
    }

    // Créer une session aléatoire
    const sessionToken = creerJeton();
    const sessionHash = await hasherSHA256(sessionToken);

    const expiration = new Date(
      Date.now() + 7 * 24 * 60 * 60 * 1000
    ).toISOString();

    // Consommer le lien une seule fois
    const consommation = await env.DB.prepare(`
      UPDATE connexions_artistes
      SET date_utilisation = CURRENT_TIMESTAMP
      WHERE id = ?
        AND date_utilisation IS NULL
        AND julianday(date_expiration) > julianday('now')
    `).bind(connexion.id).run();

    if (consommation.meta?.changes !== 1) {
      return Response.json(
        { erreur: "Ce lien a déjà été utilisé ou est expiré." },
        { status: 401 }
      );
    }

    await env.DB.prepare(`
      INSERT INTO sessions_artistes (
        courriel,
        token_hash,
        artiste_id,
        date_expiration
      )
      VALUES (?, ?, ?, ?)
    `).bind(
      connexion.courriel,
      sessionHash,
      artisteId,
      expiration
    ).run();

    return new Response(
      JSON.stringify({
        message: "Connexion réussie.",
        artisteId
      }),
      {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "Set-Cookie":
            `artiste_session=${sessionToken}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800`,
          "Cache-Control": "no-store"
        }
      }
    );

  } catch (error) {
    return Response.json(
      { erreur: "Impossible de vérifier le lien de connexion." },
      { status: 500 }
    );
  }
}
