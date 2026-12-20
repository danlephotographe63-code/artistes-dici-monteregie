
async function hasherSHA256(valeur) {
  const resultat = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(valeur)
  );

  return Array.from(new Uint8Array(resultat))
    .map(octet => octet.toString(16).padStart(2, "0"))
    .join("");
}

async function obtenirArtiste(request, env) {
  const cookies = request.headers.get("Cookie") || "";
  const correspondance = cookies.match(
    /(?:^|;\s*)artiste_session=([^;]+)/
  );

  if (!correspondance) return null;

  let token;

  try {
    token = decodeURIComponent(correspondance[1]);
  } catch {
    return null;
  }

  if (!/^[a-f0-9]{64}$/i.test(token)) return null;

  const tokenHash = await hasherSHA256(token);

  const session = await env.DB.prepare(`
    SELECT id, artiste_id
    FROM sessions_artistes
    WHERE token_hash = ?
      AND revoquee = 0
      AND julianday(date_expiration) > julianday('now')
    LIMIT 1
  `).bind(tokenHash).first();

  if (!session || !session.artiste_id) return null;

  const artiste = await env.DB.prepare(`
    SELECT a.id, a.candidature_id
    FROM artistes a
    INNER JOIN candidatures c
      ON c.id = a.candidature_id
    WHERE a.id = ?
      AND LOWER(TRIM(a.statut)) = 'publie'
      AND LOWER(TRIM(c.statut)) = 'acceptée'
    LIMIT 1
  `).bind(session.artiste_id).first();

  if (!artiste) return null;

  await env.DB.prepare(`
    UPDATE sessions_artistes
    SET date_derniere_activite = CURRENT_TIMESTAMP
    WHERE id = ?
  `).bind(session.id).run();

  return artiste;
}

async function verifierImage(fichier) {
  const debut = new Uint8Array(
    await fichier.slice(0, 12).arrayBuffer()
  );

  if (
    fichier.type === "image/jpeg" &&
    debut[0] === 0xff &&
    debut[1] === 0xd8 &&
    debut[2] === 0xff
  ) return "jpg";

  if (
    fichier.type === "image/png" &&
    debut[0] === 0x89 &&
    debut[1] === 0x50 &&
    debut[2] === 0x4e &&
    debut[3] === 0x47
  ) return "png";

  if (
    fichier.type === "image/webp" &&
    String.fromCharCode(...debut.slice(0, 4)) === "RIFF" &&
    String.fromCharCode(...debut.slice(8, 12)) === "WEBP"
  ) return "webp";

  return null;
}

// CONSULTER SES PHOTOS
export async function onRequestGet({ request, env }) {
  if (!env.DB) {
    return Response.json(
      { erreur: "Base de données indisponible." },
      { status: 500 }
    );
  }

  try {
    const artiste = await obtenirArtiste(request, env);

    if (!artiste) {
      return Response.json(
        { erreur: "Connexion requise ou profil non admissible." },
        { status: 401 }
      );
    }

    // Inclut les anciennes photos liées uniquement à la candidature.
    const resultat = await env.DB.prepare(`
      SELECT
        id,
        nom_fichier,
        statut,
        date_reception,
        date_approbation
      FROM photos_artistes
      WHERE artiste_id = ?
         OR candidature_id = ?
      ORDER BY id DESC
    `).bind(
      artiste.id,
      artiste.candidature_id
    ).all();

    const compteur = await env.DB.prepare(`
      SELECT COUNT(*) AS nombre
      FROM photos_artistes
      WHERE (artiste_id = ? OR candidature_id = ?)
        AND statut IN ('En attente', 'Approuvée')
    `).bind(
      artiste.id,
      artiste.candidature_id
    ).first();

    return Response.json(
      {
        photos: resultat.results || [],
        nombreActuel: Number(compteur?.nombre || 0),
        limite: 50
      },
      {
        headers: {
          "Cache-Control": "no-store"
        }
      }
    );

  } catch {
    return Response.json(
      { erreur: "Impossible de récupérer vos photos." },
      { status: 500 }
    );
  }
}

// AJOUTER DES PHOTOS
export async function onRequestPost({ request, env }) {
  if (!env.DB || !env.PHOTOS_BUCKET) {
    return Response.json(
      { erreur: "Base de données ou stockage indisponible." },
      { status: 500 }
    );
  }

  const objetsR2 = [];
  const photosInserees = [];

  try {
    const artiste = await obtenirArtiste(request, env);

    if (!artiste) {
      return Response.json(
        { erreur: "Connexion requise ou profil non admissible." },
        { status: 401 }
      );
    }

    const formulaire = await request.formData();

    const fichiers = formulaire.getAll("photos").filter(
      fichier => fichier instanceof File && fichier.size > 0
    );

    if (fichiers.length < 1 || fichiers.length > 10) {
      return Response.json(
        { erreur: "Choisissez de 1 à 10 photos à la fois." },
        { status: 400 }
      );
    }

    const total = fichiers.reduce(
      (somme, fichier) => somme + fichier.size,
      0
    );

    if (total > 50 * 1024 * 1024) {
      return Response.json(
        { erreur: "Le total des photos dépasse 50 Mo." },
        { status: 400 }
      );
    }

    const photosPreparees = [];

    for (const fichier of fichiers) {
      if (fichier.size > 5 * 1024 * 1024) {
        return Response.json(
          {
            erreur:
              `La photo "${fichier.name}" dépasse la limite de 5 Mo.`
          },
          { status: 400 }
        );
      }

      const extension = await verifierImage(fichier);

      if (!extension) {
        return Response.json(
          {
            erreur:
              `Le fichier "${fichier.name}" n'est pas une image JPG, PNG ou WebP valide.`
          },
          { status: 400 }
        );
      }

      photosPreparees.push({ fichier, extension });
    }

    // Compte les photos liées au profil OU à sa candidature.
    const compteur = await env.DB.prepare(`
      SELECT COUNT(*) AS nombre
      FROM photos_artistes
      WHERE (artiste_id = ? OR candidature_id = ?)
        AND statut IN ('En attente', 'Approuvée')
    `).bind(
      artiste.id,
      artiste.candidature_id
    ).first();

    const nombreActuel = Number(compteur?.nombre || 0);

    if (nombreActuel + fichiers.length > 50) {
      return Response.json(
        {
          erreur:
            `Vous avez déjà ${nombreActuel} photo(s) en attente ou approuvée(s). ` +
            `Il vous reste ${Math.max(0, 50 - nombreActuel)} place(s).`
        },
        { status: 409 }
      );
    }

    for (const element of photosPreparees) {
      const fichier = element.fichier;

      const nom = fichier.name
        .replace(/[^a-zA-Z0-9._-]/g, "_")
        .slice(0, 100) || "photo";

      const cle =
        `candidatures/${artiste.candidature_id}/` +
        `${crypto.randomUUID()}.${element.extension}`;

      await env.PHOTOS_BUCKET.put(
        cle,
        fichier.stream(),
        {
          httpMetadata: {
            contentType: fichier.type
          }
        }
      );

      objetsR2.push(cle);

      // Vérification du quota à chaque insertion.
      const insertion = await env.DB.prepare(`
        INSERT INTO photos_artistes (
          candidature_id,
          artiste_id,
          nom_fichier,
          cle_r2,
          type_mime,
          taille_octets,
          statut
        )
        SELECT ?, ?, ?, ?, ?, ?, 'En attente'
        WHERE (
          SELECT COUNT(*)
          FROM photos_artistes
          WHERE (artiste_id = ? OR candidature_id = ?)
            AND statut IN ('En attente', 'Approuvée')
        ) < 50
      `).bind(
        artiste.candidature_id,
        artiste.id,
        nom,
        cle,
        fichier.type,
        fichier.size,
        artiste.id,
        artiste.candidature_id
      ).run();

      if (!insertion.meta || insertion.meta.changes !== 1) {
        throw new Error("Limite de photos atteinte.");
      }

      const photoId = insertion.meta.last_row_id;

      if (!photoId) {
        throw new Error("Enregistrement de la photo impossible.");
      }

      photosInserees.push(photoId);
    }

    return Response.json({
      succes: true,
      message: "Photos reçues. Elles sont en attente d'approbation.",
      nombre: photosInserees.length,
      photosRestantes: Math.max(
        0,
        50 - nombreActuel - photosInserees.length
      )
    });

  } catch (error) {
    for (const id of photosInserees) {
      try {
        await env.DB.prepare(`
          DELETE FROM photos_artistes
          WHERE id = ?
        `).bind(id).run();
      } catch {}
    }

    for (const cle of objetsR2) {
      try {
        await env.PHOTOS_BUCKET.delete(cle);
      } catch {}
    }

    return Response.json(
      {
        erreur:
          "Impossible d'ajouter les photos. Veuillez réessayer."
      },
      { status: 500 }
    );
  }
}

// SUPPRIMER UNE DE SES PHOTOS
export async function onRequestDelete({ request, env }) {
  if (!env.DB || !env.PHOTOS_BUCKET) {
    return Response.json(
      { erreur: "Service de stockage indisponible." },
      { status: 500 }
    );
  }

  try {
    const artiste = await obtenirArtiste(request, env);

    if (!artiste) {
      return Response.json(
        { erreur: "Connexion requise ou profil non admissible." },
        { status: 401 }
      );
    }

    const donnees = await request.json();
    const id = Number(donnees.id);

    if (!Number.isSafeInteger(id) || id < 1) {
      return Response.json(
        { erreur: "Identifiant de photo invalide." },
        { status: 400 }
      );
    }

    // Autorise aussi la gestion des anciennes photos liées à la candidature.
    const photo = await env.DB.prepare(`
      SELECT id, cle_r2
      FROM photos_artistes
      WHERE id = ?
        AND (artiste_id = ? OR candidature_id = ?)
      LIMIT 1
    `).bind(
      id,
      artiste.id,
      artiste.candidature_id
    ).first();

    if (!photo) {
      return Response.json(
        { erreur: "Cette photo est introuvable dans votre profil." },
        { status: 404 }
      );
    }

    if (!photo.cle_r2) {
      return Response.json(
        { erreur: "Clé de stockage invalide." },
        { status: 409 }
      );
    }

    await env.PHOTOS_BUCKET.delete(photo.cle_r2);

    const suppression = await env.DB.prepare(`
      DELETE FROM photos_artistes
      WHERE id = ?
        AND (artiste_id = ? OR candidature_id = ?)
        AND cle_r2 = ?
    `).bind(
      id,
      artiste.id,
      artiste.candidature_id,
      photo.cle_r2
    ).run();

    if (!suppression.meta || suppression.meta.changes !== 1) {
      return Response.json(
        { erreur: "La suppression dans la base de données a échoué." },
        { status: 409 }
      );
    }

    return Response.json({
      succes: true,
      message: "Votre photo a été supprimée."
    });

  } catch {
    return Response.json(
      { erreur: "Impossible de supprimer cette photo." },
      { status: 500 }
    );
  }
}
