
export async function onRequestGet({ env }) {
  if (!env.DB) {
    return Response.json(
      { erreur: "Base de données non configurée." },
      { status: 500 }
    );
  }

  try {
    const result = await env.DB.prepare(
      `SELECT
         id,
         nom,
         discipline,
         municipalite,
         presentation,

         CASE
           WHEN COALESCE(liens_publics_autorises, 0) = 1
           THEN site_web
           ELSE NULL
         END AS site_web,

         CASE
           WHEN COALESCE(liens_publics_autorises, 0) = 1
           THEN facebook
           ELSE NULL
         END AS facebook,

         CASE
           WHEN COALESCE(liens_publics_autorises, 0) = 1
           THEN instagram
           ELSE NULL
         END AS instagram,

         CASE
           WHEN COALESCE(liens_publics_autorises, 0) = 1
           THEN tiktok
           ELSE NULL
         END AS tiktok,

         photo,
         description_oeuvres,
         contact_public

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
