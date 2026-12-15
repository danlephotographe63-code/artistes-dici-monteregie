
export async function onRequestPost({ request, env }) {
  try {
    const data = await request.json();

    const champs = [
      "nom",
      "courriel",
      "discipline",
      "municipalite",
      "presentation"
    ];

    for (const champ of champs) {
      if (!data[champ] || !String(data[champ]).trim()) {
        return Response.json(
          { erreur: `Le champ ${champ} est obligatoire.` },
          { status: 400 }
        );
      }
    }

    // Vérification obligatoire du consentement
    if (data.autorisation !== "oui") {
      return Response.json(
        { erreur: "Vous devez accepter les conditions avant de soumettre votre candidature." },
        { status: 400 }
      );
    }

    await env.DB.prepare(`
      INSERT INTO candidatures (
        nom,
        courriel,
        discipline,
        municipalite,
        presentation,
        site_web,
        description_oeuvres,
        contact_public
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(
      String(data.nom).trim(),
      String(data.courriel).trim(),
      String(data.discipline).trim(),
      String(data.municipalite).trim(),
      String(data.presentation).trim(),
      data.site_web || null,
      data.description_oeuvres || null,
      data.contact_public || null
    ).run();

    return Response.json(
      { message: "Candidature reçue avec succès." },
      { status: 201 }
    );

  } catch (error) {
    return Response.json(
      { erreur: "Impossible de recevoir la candidature." },
      { status: 500 }
    );
  }
}
