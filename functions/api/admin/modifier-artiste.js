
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

  // Protection permanente des profils personnels ID 1 et ID 3.
  if ([1, 3].includes(id)) {
    return Response.json(
      { erreur: "Ce profil est protégé contre les modifications." },
      { status: 403 }
    );
  }

  const champs = [
    "nom",
    "discipline",
    "municipalite",
    "presentation",
    "site_web",
    "facebook",
    "instagram",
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

  const disciplines = [
    "photographie",
    "peinture",
    "numerique"
  ];

  if (!disciplines.includes(donnees.discipline)) {
    return Response.json(
      { erreur: "Discipline non autorisée." },
      { status: 400 }
    );
  }

  const contacts = [
    "",
    "Courriel",
    "Site Web",
    "Facebook",
    "Instagram",
    "Aucun"
  ];

  if (!contacts.includes(donnees.contact_public ?? "")) {
    return Response.json(
      { erreur: "Type de contact non autorisé." },
      { status: 400 }
    );
  }

  // Validation des nouveaux liens lorsqu'ils sont fournis.
  const liens = {};

  for (const champ of ["site_web", "facebook", "instagram"]) {
    if (donnees[champ] !== undefined) {
      const resultat = validerLien(donnees[champ] ?? "", champ);

      if (!resultat.valide) {
        return Response.json(
          { erreur: resultat.erreur },
          { status: 400 }
        );
      }

      liens[champ] = resultat.valeur;
    }
  }

  // Le consentement est facultatif dans la requête.
  // S'il est absent, la valeur déjà enregistrée est conservée.
  let consentementFourni = donnees.liens_publics_autorises !== undefined;
  let consentement = null;

  if (consentementFourni) {
    const valeur = donnees.liens_publics_autorises;

    if (
      valeur === true ||
      valeur === 1 ||
      valeur === "1"
    ) {
      consentement = 1;
    } else if (
      valeur === false ||
      valeur === 0 ||
      valeur === "0"
    ) {
      consentement = 0;
    } else {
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
        site_web = ?,
        facebook = CASE WHEN ? = 1 THEN ? ELSE facebook END,
        instagram = CASE WHEN ? = 1 THEN ? ELSE instagram END,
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
      donnees.site_web?.trim() || "",
      donnees.facebook !== undefined ? 1 : 0,
      liens.facebook ?? "",
      donnees.instagram !== undefined ? 1 : 0,
      liens.instagram ?? "",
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
