
export async function onRequestGet({ request, env }) {
  if (!env.DB || !env.PHOTOS_BUCKET) {
    return new Response("Configuration manquante.", {
      status: 500
    });
  }

  const url = new URL(request.url);
  const id = Number(url.searchParams.get("id"));

  if (!Number.isSafeInteger(id) || id < 1) {
    return new Response("Identifiant invalide.", {
      status: 400
    });
  }

  try {
    const photo = await env.DB.prepare(`
      SELECT p.cle_r2, p.type_mime
      FROM photos_artistes p
      INNER JOIN artistes a
        ON a.candidature_id = p.candidature_id
      WHERE p.id = ?
        AND p.statut = 'Approuvée'
        AND a.statut = 'Publie'
      LIMIT 1
    `).bind(id).first();

    if (!photo) {
      return new Response("Photo introuvable.", {
        status: 404
      });
    }

    const typesAutorises = [
      "image/jpeg",
      "image/png",
      "image/webp"
    ];

    if (!typesAutorises.includes(photo.type_mime)) {
      return new Response("Type de photo non autorisé.", {
        status: 415
      });
    }

    const objet = await env.PHOTOS_BUCKET.get(photo.cle_r2);

    if (!objet) {
      return new Response("Photo introuvable.", {
        status: 404
      });
    }

    return new Response(objet.body, {
      headers: {
        "Content-Type": photo.type_mime,
        "Cache-Control": "private, no-store",
        "X-Content-Type-Options": "nosniff"
      }
    });

  } catch (error) {
    return new Response("Erreur lors du chargement de la photo.", {
      status: 500
    });
  }
}
