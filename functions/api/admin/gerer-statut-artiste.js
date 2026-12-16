
async function verifierSession(request, secret) {
  const cookies = request.headers.get("Cookie") || "";
  const match = cookies.match(/(?:^|;\s*)admin_session=([^;]+)/);

  if (!match) return false;

  try {
    const [expiration, signature] = decodeURIComponent(match[1]).split(".");

    if (!expiration || !signature || Date.now() > Number(expiration)) {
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
    const bytes = Uint8Array.from(atob(padded), c => c.charCodeAt(0));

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

  let donnees;

  try {
    donnees = await request.json();
  } catch {
    return Response.json(
      { erreur: "Données JSON invalides." },
      { status: 400 }
    );
  }

  const id = Number(donnees.id);
  const statut = donnees.statut;

  if (!Number.isInteger(id) || id < 1) {
    return Response.json(
      { erreur: "Identifiant d'artiste invalide." },
      { status: 400 }
    );
  }

  if (!["Masqué", "Publie"].includes(statut)) {
    return Response.json(
      { erreur: "Statut non autorisé." },
      { status: 400 }
    );
  }

  // Protection des deux profils personnels
  if ([1, 3].includes(id)) {
    return Response.json(
      { erreur: "Ce profil est protégé contre les modifications." },
      { status: 403 }
    );
  }

  try {
    // Vérifier que l'artiste existe et retrouver sa candidature
    const artiste = await env.DB.prepare(`
      SELECT id, candidature_id, statut
      FROM artistes
      WHERE id = ?
    `).bind(id).first();

    if (!artiste) {
      return Response.json(
        { erreur: "Artiste introuvable." },
        { status: 404 }
      );
    }

    // Avant toute publication, vérifier la candidature associée
    if (statut === "Publie") {
      if (!artiste.candidature_id) {
        return Response.json(
          { erreur: "Publication refusée : aucune candidature associée." },
          { status: 403 }
        );
      }

      const candidature = await env.DB.prepare(`
        SELECT statut
        FROM candidatures
        WHERE id = ?
      `).bind(artiste.candidature_id).first();

      if (!candidature || candidature.statut !== "Acceptée") {
        return Response.json(
          { erreur: "Publication refusée : la candidature doit être acceptée." },
          { status: 403 }
        );
      }
    }

    const resultat = await env.DB.prepare(`
      UPDATE artistes
      SET statut = ?
      WHERE id = ?
      AND statut IN ('Masqué', 'Publie')
    `).bind(statut, id).run();

    if (resultat.meta.changes !== 1) {
      return Response.json(
        { erreur: "Profil introuvable ou statut inchangé." },
        { status: 404 }
      );
    }

    return Response.json({
      succes: true,
      message: "Statut du profil modifié avec succès.",
      statut
    });

  } catch (error) {
    return Response.json(
      { erreur: "Impossible de modifier le statut du profil." },
      { status: 500 }
    );
  }
}
