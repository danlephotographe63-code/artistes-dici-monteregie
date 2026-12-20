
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

function validerLien(valeur, nomChamp) {
  if (typeof valeur !== "string") {
    return {
      valide: false,
      erreur: "Le champ " + nomChamp + " doit être du texte."
    };
  }

  const lien = valeur.trim();

  if (!lien) {
    return { valide: true, valeur: "" };
  }

  if (lien.length > 500) {
    return {
      valide: false,
      erreur: "Le lien " + nomChamp + " est trop long."
    };
  }

  try {
    const url = new URL(lien);

    if (
      !["http:", "https:"].includes(url.protocol) ||
      !url.hostname.includes(".")
    ) {
      throw new Error("Lien invalide");
    }

    return { valide: true, valeur: lien };
  } catch {
    return {
      valide: false,
      erreur: "Veuillez fournir un lien valide pour " + nomChamp + "."
    };
  }
}

function validerConsentement(valeur) {
  if (
    valeur === true ||
    valeur === 1 ||
    valeur === "1"
  ) {
    return 1;
  }

  if (
    valeur === false ||
    valeur === 0 ||
    valeur === "0"
  ) {
    return 0;
  }

  return null;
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

  if (
    !donnees ||
    typeof donnees !== "object" ||
    Array.isArray(donnees)
  ) {
    return Response.json(
      { erreur: "Format des données invalide." },
      { status: 400 }
    );
  }

  const id = Number(donnees.id);

  if (!Number.isInteger(id) || id < 1) {
    return Response.json(
      { erreur: "Identifiant invalide." },
      { status: 400 }
    );
  }

  /*
   * PROFILS PROTÉGÉS ID 1 ET ID 3
   *
   * Autorisation limitée aux quatre liens publics
   * et au consentement explicite.
   *
   * Le nom, les photos, la présentation,
   * la discipline et le statut ne peuvent pas
   * être modifiés par cette voie.
   */

  if ([1, 3].includes(id)) {
    const champsAutorises = [
      "id",
      "site_web",
      "facebook",
      "instagram",
      "tiktok",
      "liens_publics_autorises"
    ];

    const champsInterdits = Object.keys(donnees).filter(
      champ => !champsAutorises.includes(champ)
    );

    if (champsInterdits.length > 0) {
      return Response.json(
        {
          erreur:
            "Ce profil est protégé. Seuls les liens publics et leur consentement peuvent être modifiés."
        },
        { status: 403 }
      );
    }

    const liens = {};

    for (const champ of ["site_web", "facebook", "instagram", "tiktok"]) {
      if (donnees[champ] !== undefined) {
        const resultat = validerLien(donnees[champ], champ);

        if (!resultat.valide) {
          return Response.json(
            { erreur: resultat.erreur },
            { status: 400 }
          );
        }

        liens[champ] = resultat.valeur;
      }
    }

    const consentementFourni =
      donnees.liens_publics_autorises !== undefined;

    let consentement = null;

    if (consentementFourni) {
      consentement = validerConsentement(
        donnees.liens_publics_autorises
      );

      if (consentement === null) {
        return Response.json(
          { erreur: "Valeur de consentement invalide." },
          { status: 400 }
        );
      }
    }

    if (
      Object.keys(liens).length === 0 &&
      !consentementFourni
    ) {
      return Response.json(
        { erreur: "Aucune modification de lien ou de consentement fournie." },
        { status: 400 }
      );
    }

    try {
      const resultat = await env.DB.prepare(`
        UPDATE artistes
        SET
          site_web = CASE WHEN ? = 1 THEN ? ELSE site_web END,
          facebook = CASE WHEN ? = 1 THEN ? ELSE facebook END,
          instagram = CASE WHEN ? = 1 THEN ? ELSE instagram END,
          tiktok = CASE WHEN ? = 1 THEN ? ELSE tiktok END,
          liens_publics_autorises = CASE WHEN ? = 1 THEN ? ELSE liens_publics_autorises END
        WHERE id = ?
      `).bind(
        donnees.site_web !== undefined ? 1 : 0,
        liens.site_web ?? "",
        donnees.facebook !== undefined ? 1 : 0,
        liens.facebook ?? "",
        donnees.instagram !== undefined ? 1 : 0,
        liens.instagram ?? "",
        donnees.tiktok !== undefined ? 1 : 0,
        liens.tiktok ?? "",
        consentementFourni ? 1 : 0,
        consentement,
        id
      ).run();

      if (resultat.meta.changes !== 1) {
        return Response.json(
          { erreur: "Profil protégé introuvable ou non modifié." },
          { status: 404 }
        );
      }

      return Response.json({
        succes: true,
        message: "Liens publics du profil protégé modifiés avec succès."
      });

    } catch (error) {
      return Response.json(
        { erreur: "Impossible de modifier les liens du profil protégé." },
        { status: 500 }
      );
    }
  }

  /*
   * MODIFICATION NORMALE DES AUTRES ARTISTES
   */

  const champs = [
    "nom",
    "discipline",
    "municipalite",
    "presentation",
    "site_web",
    "facebook",
    "instagram",
    "tiktok",
    "photo",
    "description_oeuvres",
    "contact_public"
  ];

  for (const champ of champs) {
    if (
      donnees[champ] !== undefined &&
      donnees[champ] !== null &&
      typeof donnees[champ] !== "string"
    ) {
      return Response.json(
        { erreur: "Format invalide pour le champ " + champ + "." },
        { status: 400 }
      );
    }
  }

  const nom = donnees.nom?.trim();

  if (!nom) {
    return Response.json(
      { erreur: "Le nom de l'artiste est obligatoire." },
      { status: 400 }
    );
  }

  // LES SIX DISCIPLINES AUTORISÉES
  const disciplines = [
    "photographie",
    "peinture",
    "numerique",
    "evenements",
    "sport",
    "sculpture"
  ];

  if (!disciplines.includes(donnees.discipline)) {
    return Response.json(
      { erreur: "Discipline non autorisée." },
      { status: 400 }
    );
  }

  // TYPES DE CONTACT AUTORISÉS
  const contacts = [
    "",
    "Courriel",
    "Site Web",
    "Facebook",
    "Instagram",
    "TikTok",
    "Aucun"
  ];

  if (!contacts.includes(donnees.contact_public ?? "")) {
    return Response.json(
      { erreur: "Type de contact non autorisé." },
      { status: 400 }
    );
  }

  const liens = {};

  for (const champ of ["site_web", "facebook", "instagram", "tiktok"]) {
    if (donnees[champ] !== undefined) {
      const resultat = validerLien(donnees[champ], champ);

      if (!resultat.valide) {
        return Response.json(
          { erreur: resultat.erreur },
          { status: 400 }
        );
      }

      liens[champ] = resultat.valeur;
    }
  }

  const consentementFourni =
    donnees.liens_publics_autorises !== undefined;

  let consentement = null;

  if (consentementFourni) {
    consentement = validerConsentement(
      donnees.liens_publics_autorises
    );

    if (consentement === null) {
      return Response.json(
        { erreur: "Valeur de consentement invalide." },
        { status: 400 }
      );
    }
  }

  try {
    const resultat = await env.DB.prepare(`
      UPDATE artistes
      SET
        nom = ?,
        discipline = ?,
        municipalite = ?,
        presentation = ?,
        site_web = CASE WHEN ? = 1 THEN ? ELSE site_web END,
        facebook = CASE WHEN ? = 1 THEN ? ELSE facebook END,
        instagram = CASE WHEN ? = 1 THEN ? ELSE instagram END,
        tiktok = CASE WHEN ? = 1 THEN ? ELSE tiktok END,
        liens_publics_autorises = CASE WHEN ? = 1 THEN ? ELSE liens_publics_autorises END,
        photo = ?,
        description_oeuvres = ?,
        contact_public = ?
      WHERE id = ?
    `).bind(
      nom,
      donnees.discipline,
      donnees.municipalite?.trim() || "",
      donnees.presentation?.trim() || "",
      donnees.site_web !== undefined ? 1 : 0,
      liens.site_web ?? "",
      donnees.facebook !== undefined ? 1 : 0,
      liens.facebook ?? "",
      donnees.instagram !== undefined ? 1 : 0,
      liens.instagram ?? "",
      donnees.tiktok !== undefined ? 1 : 0,
      liens.tiktok ?? "",
      consentementFourni ? 1 : 0,
      consentement,
      donnees.photo?.trim() || null,
      donnees.description_oeuvres?.trim() || "",
      donnees.contact_public ?? "",
      id
    ).run();

    if (resultat.meta.changes !== 1) {
      return Response.json(
        { erreur: "Artiste introuvable ou non modifié." },
        { status: 404 }
      );
    }

    return Response.json({
      succes: true,
      message: "Profil modifié avec succès."
    });

  } catch (error) {
    return Response.json(
      { erreur: "Impossible de modifier le profil." },
      { status: 500 }
    );
  }
}
