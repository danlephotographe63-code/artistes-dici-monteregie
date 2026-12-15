
export async function onRequestGet({ request, env }) {
  if (!env.DB) {
    return Response.json(
      { erreur: "Base de données non configurée." },
      { status: 500 }
    );
  }

  const url = new URL(request.url);
  const id = Number(url.searchParams.get("id"));

  if (!Number.isInteger(id) || id < 1) {
    return Response.json(
      { erreur: "Identifiant d'artiste invalide." },
      { status: 400 }
    );
  }

  try {
    const artiste = await env.DB.prepare(
      `SELECT id, nom, discipline, municipalite,
              presentation, site_web, photo,
              description_oeuvres, contact_public
       FROM artistes
       WHERE id = ? AND statut = 'Publie'`
    ).bind(id).first();

    if (!artiste) {
      return Response.json(
        { erreur: "Artiste introuvable." },
        { status: 404 }
      );
    }

    return Response.json(artiste);

  } catch (error) {
    return Response.json(
      { erreur: "Impossible de charger le profil." },
      { status: 500 }
    );
  }
}
