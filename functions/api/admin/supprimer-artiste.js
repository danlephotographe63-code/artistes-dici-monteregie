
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

  if (!Number.isInteger(id) || id < 1) {
    return Response.json(
      { erreur: "Identifiant d'artiste invalide." },
      { status: 400 }
    );
  }

  // Protection permanente des deux profils existants.
  if ([1, 3].includes(id)) {
    return Response.json(
      { erreur: "Ce profil est protégé contre la suppression." },
      { status: 403 }
    );
  }

  try {
    const artiste = await env.DB.prepare(`
      SELECT id, nom, statut
      FROM artistes
      WHERE id = ?
    `).bind(id).first();

    if (!artiste) {
      return Response.json(
        { erreur: "Artiste introuvable." },
        { status: 404 }
      );
    }

    // Seul le profil est supprimé.
    // La candidature associée est conservée.
    const resultat = await env.DB.prepare(`
      DELETE FROM artistes
      WHERE id = ?
    `).bind(id).run();

    if (resultat.meta.changes !== 1) {
      return Response.json(
        { erreur: "La suppression n'a pas été effectuée." },
        { status: 409 }
      );
    }

    return Response.json({
      succes: true,
      message: "Profil supprimé définitivement.",
      id: artiste.id
    });

  } catch (error) {
    return Response.json(
      { erreur: "Impossible de supprimer le profil." },
      { status: 500 }
    );
  }
}
