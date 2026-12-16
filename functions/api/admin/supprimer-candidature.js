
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
      { erreur: "Identifiant de candidature invalide." },
      { status: 400 }
    );
  }

  try {
    const resultat = await env.DB.prepare(`
      DELETE FROM candidatures
      WHERE id = ?
      AND statut = 'Refusée'
      AND NOT EXISTS (
        SELECT 1
        FROM artistes
        WHERE artistes.candidature_id = candidatures.id
      )
    `).bind(id).run();

    if (resultat.meta.changes !== 1) {
      return Response.json(
        {
          erreur: "Suppression refusée. La candidature est introuvable, n'est pas refusée ou possède un profil associé."
        },
        { status: 409 }
      );
    }

    return Response.json({
      succes: true,
      message: "Candidature supprimée définitivement."
    });

  } catch (error) {
    return Response.json(
      { erreur: "Impossible de supprimer la candidature." },
      { status: 500 }
    );
  }
}
