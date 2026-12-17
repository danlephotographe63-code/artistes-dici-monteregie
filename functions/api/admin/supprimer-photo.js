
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
  if (!env.ADMIN_PASSWORD || !env.DB || !env.PHOTOS_BUCKET) {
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

  if (!Number.isSafeInteger(id) || id <= 0) {
    return Response.json(
      { erreur: "Identifiant de photo invalide." },
      { status: 400 }
    );
  }

  try {
    const photo = await env.DB.prepare(`
      SELECT id, cle_r2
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

    if (!photo.cle_r2 || typeof photo.cle_r2 !== "string") {
      return Response.json(
        { erreur: "Clé de stockage de la photo invalide." },
        { status: 409 }
      );
    }

    // Supprimer uniquement le fichier R2 de cette photo.
    await env.PHOTOS_BUCKET.delete(photo.cle_r2);

    // Supprimer uniquement son enregistrement dans D1.
    const resultat = await env.DB.prepare(`
      DELETE FROM photos_artistes
      WHERE id = ?
      AND cle_r2 = ?
    `).bind(id, photo.cle_r2).run();

    if (resultat.meta.changes !== 1) {
      return Response.json(
        {
          erreur: "Le fichier a été supprimé, mais l'enregistrement n'a pas pu être supprimé de la base de données."
        },
        { status: 409 }
      );
    }

    return Response.json({
      succes: true,
      message: "Photo supprimée définitivement.",
      id
    });

  } catch (error) {
    return Response.json(
      { erreur: "Impossible de supprimer cette photo." },
      { status: 500 }
    );
  }
}
