
export async function onRequestGet({ env }) {
  if (!env.DB) {
    return Response.json(
      { erreur: "Base de données non configurée." },
      { status: 500 }
    );
  }

  try {
    const result = await env.DB.prepare(
      `SELECT id, nom, discipline, municipalite,
              presentation, site_web, photo,
              description_oeuvres, contact_public
       FROM artistes
       WHERE statut = 'Publie'
       ORDER BY nom ASC`
    ).all();

    return Response.json(result.results || []);

  } catch (error) {
    return Response.json(
      { erreur: "Impossible de charger les artistes." },
      { status: 500 }
    );
  }
}
