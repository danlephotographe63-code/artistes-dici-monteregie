
export async function onRequestPost({ request, env }) {
  const objetsR2 = [];
  let candidatureId = null;

  try {
    if (!env.DB || !env.PHOTOS_BUCKET) {
      return Response.json(
        { erreur: "La base de données ou le stockage des photos est indisponible." },
        { status: 500 }
      );
    }

    const formulaire = await request.formData();

    // CHAMPS OBLIGATOIRES
    const champs = [
      "nom",
      "courriel",
      "discipline",
      "municipalite",
      "presentation"
    ];

    for (const champ of champs) {
      const valeur = formulaire.get(champ);

      if (typeof valeur !== "string" || !valeur.trim()) {
        return Response.json(
          { erreur: `Le champ ${champ} est obligatoire.` },
          { status: 400 }
        );
      }
    }

    // RÉCUPÉRATION DES RENSEIGNEMENTS
    const nom = formulaire.get("nom").trim();
    const courriel = formulaire.get("courriel").trim();
    const discipline = formulaire.get("discipline").trim();
    const municipalite = formulaire.get("municipalite").trim();
    const presentation = formulaire.get("presentation").trim();

    // VALIDATION DU COURRIEL
    const formatCourriel = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

    if (!formatCourriel.test(courriel)) {
      return Response.json(
        { erreur: "Veuillez fournir une adresse courriel valide." },
        { status: 400 }
      );
    }

   // LES DISCIPLINES AUTORISÉES
const disciplinesAutorisees = [
  "photographie",
  "peinture",
  "numerique",
  "evenements",
  "sport",
  "sculpture",
  "groupes"
];

    if (!disciplinesAutorisees.includes(discipline)) {
      return Response.json(
        { erreur: "La discipline sélectionnée n'est pas autorisée." },
        { status: 400 }
      );
    }

    // AUTORISATION OBLIGATOIRE
    if (formulaire.get("autorisation") !== "oui") {
      return Response.json(
        {
          erreur: "Vous devez accepter les conditions avant de soumettre votre candidature."
        },
        { status: 400 }
      );
    }

    // CONTACT PUBLIC
    const contactsAutorises = [
      "",
      "Courriel",
      "Site Web",
      "Facebook",
      "Instagram",
      "Aucun"
    ];

    const contactPublic = formulaire.get("contact_public");

    const contact = typeof contactPublic === "string"
      ? contactPublic.trim()
      : "";

    if (!contactsAutorises.includes(contact)) {
      return Response.json(
        { erreur: "Le choix de contact public est invalide." },
        { status: 400 }
      );
    }

    // VALIDATION DES LIENS
    function lireLien(nomChamp) {
      const valeur = formulaire.get(nomChamp);

      if (valeur === null || valeur === "") {
        return null;
      }

      if (typeof valeur !== "string") {
        throw new Error(`Le lien ${nomChamp} est invalide.`);
      }

      const lien = valeur.trim();

      if (!lien) {
        return null;
      }

      if (lien.length > 500) {
        throw new Error(`Le lien ${nomChamp} est trop long.`);
      }

      try {
        const url = new URL(lien);

        if (
          !["https:", "http:"].includes(url.protocol) ||
          !url.hostname.includes(".")
        ) {
          throw new Error();
        }
      } catch {
        throw new Error(
          `Veuillez fournir un lien valide pour ${nomChamp}. Utilisez une adresse commençant par https://.`
        );
      }

      return lien;
    }

    const site = lireLien("site_web");
    const facebook = lireLien("facebook");
    const instagram = lireLien("instagram");
    const tiktok = lireLien("tiktok");

    // CONSENTEMENT À L'AFFICHAGE PUBLIC DES LIENS
    const consentementLiens = formulaire.get("liens_publics_autorises");

    if (
      consentementLiens !== null &&
      consentementLiens !== "1"
    ) {
      return Response.json(
        { erreur: "Le consentement à l'affichage public est invalide." },
        { status: 400 }
      );
    }

    const liensPublicsAutorises =
      consentementLiens === "1" ? 1 : 0;

    // DESCRIPTION DES ŒUVRES
    const description = formulaire.get("description_oeuvres");

    const descriptionOeuvres = typeof description === "string"
      ? description.trim() || null
      : null;

    // PHOTOS : MAXIMUM 10
    const fichiers = formulaire.getAll("photos").filter(
      fichier => fichier instanceof File && fichier.size > 0
    );
const nombreMaximal = discipline === "groupes" ? 1 : 10;

if (fichiers.length > nombreMaximal) {
  return Response.json(
    { erreur: "Vous pouvez envoyer un maximum de " + nombreMaximal + " photo(s)." },
    { status: 400 }
  );
}

    // MAXIMUM 50 MO POUR L'ENSEMBLE DES PHOTOS
    const totalPhotos = fichiers.reduce(
      (somme, fichier) => somme + fichier.size,
      0
    );

    if (totalPhotos > 50 * 1024 * 1024) {
      return Response.json(
        { erreur: "Le total des photos ne doit pas dépasser 50 Mo." },
        { status: 400 }
      );
    }

    // FORMATS ACCEPTÉS ET VÉRIFICATION DES SIGNATURES
    const typesAcceptes = {
      "image/jpeg": {
        extension: "jpg",
        signature: bytes =>
          bytes[0] === 0xFF &&
          bytes[1] === 0xD8 &&
          bytes[2] === 0xFF
      },

      "image/png": {
        extension: "png",
        signature: bytes =>
          bytes[0] === 0x89 &&
          bytes[1] === 0x50 &&
          bytes[2] === 0x4E &&
          bytes[3] === 0x47
      },

      "image/webp": {
        extension: "webp",
        signature: bytes =>
          bytes[0] === 0x52 &&
          bytes[1] === 0x49 &&
          bytes[2] === 0x46 &&
          bytes[3] === 0x46 &&
          bytes[8] === 0x57 &&
          bytes[9] === 0x45 &&
          bytes[10] === 0x42 &&
          bytes[11] === 0x50
      }
    };

    const photosPreparees = [];

    for (const fichier of fichiers) {

      // MAXIMUM 5 MO PAR PHOTO
      if (fichier.size > 5 * 1024 * 1024) {
        return Response.json(
          {
            erreur: `La photo "${fichier.name}" dépasse la limite de 5 Mo.`
          },
          { status: 400 }
        );
      }

      const type = typesAcceptes[fichier.type];

      if (!type) {
        return Response.json(
          {
            erreur: `Le format de "${fichier.name}" n'est pas accepté. Utilisez JPG, PNG ou WebP.`
          },
          { status: 400 }
        );
      }

      const contenu = await fichier.arrayBuffer();
      const debut = new Uint8Array(contenu).slice(0, 12);

      if (!type.signature(debut)) {
        return Response.json(
          {
            erreur: `Le fichier "${fichier.name}" ne semble pas être une image valide.`
          },
          { status: 400 }
        );
      }

      photosPreparees.push({
        fichier,
        contenu,
        typeMime: fichier.type,
        extension: type.extension
      });
    }

    // ENREGISTRER LA CANDIDATURE
    const insertion = await env.DB.prepare(`
      INSERT INTO candidatures (
        nom,
        courriel,
        discipline,
        municipalite,
        presentation,
        site_web,
        facebook,
        instagram,
        tiktok,
        liens_publics_autorises,
        description_oeuvres,
        contact_public
      )
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(
      nom,
      courriel,
      discipline,
      municipalite,
      presentation,
      site,
      facebook,
      instagram,
      tiktok,
      liensPublicsAutorises,
      descriptionOeuvres,
      contact || null
    ).run();

    candidatureId = insertion.meta?.last_row_id;

    if (!candidatureId) {
      throw new Error(
        "Impossible de récupérer le numéro de candidature."
      );
    }

    // ENREGISTRER LES PHOTOS DANS R2 ET D1
    for (const photo of photosPreparees) {

      const cleR2 =
        `candidatures/${candidatureId}/${crypto.randomUUID()}.${photo.extension}`;

      await env.PHOTOS_BUCKET.put(cleR2, photo.contenu, {
        httpMetadata: {
          contentType: photo.typeMime
        }
      });

      objetsR2.push(cleR2);

      await env.DB.prepare(`
        INSERT INTO photos_artistes (
          candidature_id,
          artiste_id,
          nom_fichier,
          cle_r2,
          type_mime,
          taille_octets
        )
        VALUES (?, NULL, ?, ?, ?, ?)
      `).bind(
        candidatureId,
        photo.fichier.name.slice(0, 200),
        cleR2,
        photo.typeMime,
        photo.fichier.size
      ).run();
    }

    // CONFIRMATION
    return Response.json(
      {
        message: "Candidature reçue avec succès.",
        photosRecues: photosPreparees.length
      },
      { status: 201 }
    );

  } catch (error) {

    // NETTOYAGE DES PHOTOS R2 EN CAS D'ERREUR
    for (const cle of objetsR2) {
      try {
        await env.PHOTOS_BUCKET.delete(cle);
      } catch {}
    }

    // NETTOYAGE DE LA CANDIDATURE SI NÉCESSAIRE
    if (candidatureId) {
      try {
        await env.DB.prepare(
          "DELETE FROM photos_artistes WHERE candidature_id = ?"
        ).bind(candidatureId).run();

        await env.DB.prepare(
          "DELETE FROM candidatures WHERE id = ?"
        ).bind(candidatureId).run();

      } catch {}
    }

    return Response.json(
      {
        erreur: error.message && (
          error.message.startsWith("Le lien") ||
          error.message.startsWith("Veuillez fournir un lien")
        )
          ? error.message
          : "Impossible de recevoir la candidature et ses photos. Veuillez réessayer."
      },
      { status: 500 }
    );
  }
}
