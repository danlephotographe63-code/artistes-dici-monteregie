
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
      { erreur: "Configuration manquante." },
      { status: 500 }
    );
  }

  if (!(await verifierSession(request, env.ADMIN_PASSWORD))) {
    return Response.json(
      { erreur: "Accès refusé." },
      { status: 401 }
    );
  }

  let data;

  try {
    data = await request.json();
  } catch {
    return Response.json(
      { erreur: "Requête invalide." },
      { status: 400 }
    );
  }

  if (!data || typeof data !== "object" || Array.isArray(data)) {
    return Response.json(
      { erreur: "Les données soumises sont invalides." },
      { status: 400 }
    );
  }

  const id = Number(data.id);

  if (!Number.isSafeInteger(id) || id < 1) {
    return Response.json(
      { erreur: "Identifiant invalide." },
      { status: 400 }
    );
  }

  try {
    const candidature = await env.DB.prepare(
      "SELECT statut FROM candidatures WHERE id = ?"
    ).bind(id).first();

    if (!candidature) {
      return Response.json(
        { erreur: "Candidature introuvable." },
        { status: 404 }
      );
    }

    if (candidature.statut !== "Acceptée") {
      return Response.json(
        {
          erreur: "Cette candidature doit être acceptée avant publication."
        },
        { status: 400 }
      );
    }

    const profil = await env.DB.prepare(`
      SELECT id, statut
      FROM artistes
      WHERE candidature_id = ?
    `).bind(id).first();

    if (!profil) {
      return Response.json(
        { erreur: "Aucun profil associé à cette candidature." },
        { status: 404 }
      );
    }

    // Protection permanente des profils personnels ID 1 et ID 3.
    if ([1, 3].includes(Number(profil.id))) {
      return Response.json(
        {
          erreur: "Ce profil personnel est protégé et ne peut pas être publié ou modifié par cette action."
        },
        { status: 403 }
      );
    }

    if (profil.statut === "Publie") {
      return Response.json(
        { erreur: "Ce profil est déjà publié." },
        { status: 409 }
      );
    }

    if (profil.statut !== "Masqué") {
      return Response.json(
        { erreur: "Le statut actuel du profil ne permet pas sa publication." },
        { status: 400 }
      );
    }

    const resultat = await env.DB.prepare(`
      UPDATE artistes
      SET statut = 'Publie'
      WHERE candidature_id = ?
        AND statut = 'Masqué'
    `).bind(id).run();

    if (!resultat.meta || resultat.meta.changes !== 1) {
      return Response.json(
        {
          erreur: "Le profil n'a pas pu être publié. Vérifiez son statut actuel."
        },
        { status: 409 }
      );
    }

    return Response.json({
      message: "Profil publié avec succès."
    });

  } catch (error) {
    return Response.json(
      { erreur: "Erreur lors de la publication." },
      { status: 500 }
    );
  }
}
