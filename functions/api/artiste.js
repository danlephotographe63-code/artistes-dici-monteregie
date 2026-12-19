
export async function onRequestGet({ request, env }) {
  if (!env.DB) {
    return Response.json(
      { erreur: "Base de données non configurée." },
      { status: 500 }
    );
  }

  const url = new URL(request.url);
  const id = Number(url.searchParams.get("id"));

  if (!Number.isSafeInteger(id) || id < 1) {
    return Response.json(
      { erreur: "Identifiant d'artiste invalide." },
      { status: 400 }
    );
  }

  try {
    const artiste = await env.DB.prepare(`
      SELECT id, nom, discipline, municipalite,
             presentation, site_web, facebook, instagram,
             tiktok, liens_publics_autorises, photo,
             description_oeuvres, contact_public,
             candidature_id
      FROM artistes
      WHERE id = ? AND statut = 'Publie'
    `).bind(id).first();

    if (!artiste) {
      return Response.json(
        { erreur: "Artiste introuvable." },
        { status: 404 }
      );
    }

    // Les quatre liens sont visibles uniquement avec le consentement explicite.
    if (Number(artiste.liens_publics_autorises) !== 1) {
      artiste.site_web = null;
      artiste.facebook = null;
      artiste.instagram = null;
      artiste.tiktok = null;
    }

    // Le statut de consentement n'a pas besoin d'être transmis publiquement.
    delete artiste.liens_publics_autorises;

    const resultatPhotos = await env.DB.prepare(`
      SELECT p.id, p.nom_fichier
      FROM photos_artistes p
      INNER JOIN artistes a
        ON a.candidature_id = p.candidature_id
      WHERE a.id = ?
        AND a.statut = 'Publie'
        AND p.statut = 'Approuvée'
      ORDER BY p.date_reception ASC
    `).bind(id).all();

    artiste.photos = (resultatPhotos.results || []).map(photo => ({
      id: photo.id,
      nom_fichier: photo.nom_fichier,
      url: `/api/photo-artiste?id=${encodeURIComponent(photo.id)}`
    }));

    delete artiste.candidature_id;

    return Response.json(artiste);

  } catch (error) {
    return Response.json(
      { erreur: "Impossible de charger le profil." },
      { status: 500 }
    );
  }
}
