
export async function onRequestPost({ request, env }) {
  try {
    if (!env.DB) {
      return Response.json(
        { erreur: "La base de données est indisponible." },
        { status: 500 }
      );
    }

    const data = await request.json();

    if (!data || typeof data !== "object" || Array.isArray(data)) {
      return Response.json(
        { erreur: "Les renseignements soumis sont invalides." },
        { status: 400 }
      );
    }

    // Vérification des champs obligatoires.
    const champs = [
      "nom",
      "courriel",
      "discipline",
      "municipalite",
      "presentation"
    ];

    for (const champ of champs) {
      if (
        typeof data[champ] !== "string" ||
        !data[champ].trim()
      ) {
        return Response.json(
          { erreur: `Le champ ${champ} est obligatoire.` },
          { status: 400 }
        );
      }
    }

    const nom = data.nom.trim();
    const courriel = data.courriel.trim();
    const discipline = data.discipline.trim();
    const municipalite = data.municipalite.trim();
    const presentation = data.presentation.trim();

    // Vérification du format du courriel.
    const formatCourriel = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

    if (!formatCourriel.test(courriel)) {
      return Response.json(
        { erreur: "Veuillez fournir une adresse courriel valide." },
        { status: 400 }
      );
    }

    // Seules les trois disciplines autorisées sont acceptées.
    const disciplinesAutorisees = [
      "photographie",
      "peinture",
      "numerique"
    ];

    if (!disciplinesAutorisees.includes(discipline)) {
      return Response.json(
        { erreur: "La discipline sélectionnée n'est pas autorisée. Les catégories acceptées sont photographie, peinture et dessin, et arts numériques." },
        { status: 400 }
      );
    }

    // Vérification du consentement obligatoire.
    if (data.autorisation !== "oui") {
      return Response.json(
        { erreur: "Vous devez accepter les conditions avant de soumettre votre candidature." },
        { status: 400 }
      );
    }

    // Vérification du choix de contact public.
    const contactsAutorises = [
      "",
      "Courriel",
      "Site Web",
      "Facebook",
      "Instagram",
      "Aucun"
    ];

    const contactPublic = typeof data.contact_public === "string"
      ? data.contact_public.trim()
      : "";

    if (!contactsAutorises.includes(contactPublic)) {
      return Response.json(
        { erreur: "Le choix de contact public est invalide." },
        { status: 400 }
      );
    }

    // Nettoyage des champs facultatifs.
    const siteWeb = typeof data.site_web === "string"
      ? data.site_web.trim() || null
      : null;

    const descriptionOeuvres =
      typeof data.description_oeuvres === "string"
        ? data.description_oeuvres.trim() || null
        : null;

    // Enregistrement de la candidature seulement.
    // Le statut demeure « En attente » par défaut dans D1.
    // Aucun profil public n'est créé ou publié ici.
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
      nom,
      courriel,
      discipline,
      municipalite,
      presentation,
      siteWeb,
      descriptionOeuvres,
      contactPublic || null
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
