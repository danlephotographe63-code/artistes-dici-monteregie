
async function calculerHash(token) {
  const donnees = new TextEncoder().encode(token);
  const hash = await crypto.subtle.digest("SHA-256", donnees);

  return Array.from(new Uint8Array(hash))
    .map(octet => octet.toString(16).padStart(2, "0"))
    .join("");
}

async function verifierImage(fichier) {
  const debut = new Uint8Array(
    await fichier.slice(0, 12).arrayBuffer()
  );

  const jpeg =
    debut[0] === 0xff &&
    debut[1] === 0xd8 &&
    debut[2] === 0xff;

  const png =
    debut[0] === 0x89 &&
    debut[1] === 0x50 &&
    debut[2] === 0x4e &&
    debut[3] === 0x47;

  const webp =
    String.fromCharCode(...debut.slice(0, 4)) === "RIFF" &&
    String.fromCharCode(...debut.slice(8, 12)) === "WEBP";

  if (jpeg && fichier.type === "image/jpeg") return "jpg";
  if (png && fichier.type === "image/png") return "png";
  if (webp && fichier.type === "image/webp") return "webp";

  return null;
}

/* =====================================================
   AFFICHER UNE PHOTO APPROUVÉE SUR LE PROFIL PUBLIC
   ===================================================== */

export async function onRequestGet({ request, env }) {
  if (!env.DB || !env.PHOTOS_BUCKET) {
    return new Response(
      "Configuration du stockage manquante.",
      { status: 500 }
    );
  }

  const url = new URL(request.url);
  const id = Number(url.searchParams.get("id"));

  if (!Number.isSafeInteger(id) || id < 1) {
    return new Response(
      "Identifiant de photo invalide.",
      { status: 400 }
    );
  }

  try {
    const photo = await env.DB.prepare(`
      SELECT id, cle_r2, type_mime
      FROM photos_artistes
      WHERE id = ?
        AND statut = 'Approuvée'
      LIMIT 1
    `).bind(id).first();

    if (!photo || !photo.cle_r2) {
      return new Response(
        "Photo introuvable ou non approuvée.",
        { status: 404 }
      );
    }

    const objet = await env.PHOTOS_BUCKET.get(photo.cle_r2);

    if (!objet) {
      return new Response(
        "Fichier photo introuvable dans le stockage.",
        { status: 404 }
      );
    }

    const typeMime =
      objet.httpMetadata?.contentType ||
      photo.type_mime ||
      "application/octet-stream";

    return new Response(objet.body, {
      status: 200,
      headers: {
        "Content-Type": typeMime,
        "Cache-Control": "public, max-age=3600",
        "X-Content-Type-Options": "nosniff"
      }
    });

  } catch (error) {
    return new Response(
      "Impossible de récupérer la photo.",
      { status: 500 }
    );
  }
}

/* =====================================================
   RECEVOIR LES PHOTOS AVEC UN LIEN PRIVÉ
   ===================================================== */

export async function onRequestPost({ request, env }) {
  if (!env.DB || !env.PHOTOS_BUCKET) {
    return Response.json(
      { erreur: "Configuration du stockage manquante." },
      { status: 500 }
    );
  }

  const objetsR2 = [];
  const photosInserees = [];

  let tokenHash = null;
  let lienReserve = false;

  try {
    const formulaire = await request.formData();
    const token = formulaire.get("token");

    if (
      typeof token !== "string" ||
      token.length < 32 ||
      token.length > 200
    ) {
      return Response.json(
        { erreur: "Lien privé invalide." },
        { status: 400 }
      );
    }

    tokenHash = await calculerHash(token);

    const lien = await env.DB.prepare(`
      SELECT artiste_id, candidature_id
      FROM liens_photos_artistes
      WHERE token_hash = ?
        AND revoque = 0
        AND date_utilisation IS NULL
        AND date_expiration > CURRENT_TIMESTAMP
      LIMIT 1
    `).bind(tokenHash).first();

    if (!lien) {
      return Response.json(
        { erreur: "Ce lien est invalide, expiré ou déjà utilisé." },
        { status: 403 }
      );
    }

    if ([1, 3].includes(Number(lien.artiste_id))) {
      return Response.json(
        { erreur: "Ce profil est protégé." },
        { status: 403 }
      );
    }

    const artiste = await env.DB.prepare(`
      SELECT id, candidature_id
      FROM artistes
      WHERE id = ?
        AND candidature_id = ?
        AND statut = 'Publie'
      LIMIT 1
    `).bind(
      lien.artiste_id,
      lien.candidature_id
    ).first();

    if (!artiste) {
      return Response.json(
        { erreur: "Profil d'artiste introuvable ou non publié." },
        { status: 404 }
      );
    }

    const fichiers = formulaire.getAll("photos").filter(
      fichier => fichier instanceof File && fichier.size > 0
    );

    if (fichiers.length < 1 || fichiers.length > 10) {
      return Response.json(
        { erreur: "Vous devez envoyer de 1 à 10 photos à la fois." },
        { status: 400 }
      );
    }

    const total = fichiers.reduce(
      (somme, fichier) => somme + fichier.size,
      0
    );

    if (total > 50 * 1024 * 1024) {
      return Response.json(
        { erreur: "Le total des photos ne doit pas dépasser 50 Mo." },
        { status: 400 }
      );
    }

    const televersements = [];

    for (const fichier of fichiers) {
      if (fichier.size > 5 * 1024 * 1024) {
        return Response.json(
          { erreur: "Chaque photo doit peser au maximum 5 Mo." },
          { status: 400 }
        );
      }

      const extension = await verifierImage(fichier);

      if (!extension) {
        return Response.json(
          { erreur: "Format invalide. Utilisez JPG, PNG ou WebP." },
          { status: 400 }
        );
      }

      televersements.push({
        fichier,
        extension
      });
    }

    // Compte toutes les photos liées au profil ou à sa candidature.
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

    if (nombreActuel + televersements.length > 50) {
      return Response.json(
        {
          erreur:
            `Votre profil contient déjà ${nombreActuel} photo(s) ` +
            `en attente ou approuvée(s). ` +
            `Vous pouvez ajouter au maximum ${Math.max(0, 50 - nombreActuel)} photo(s). ` +
            `La limite est de 50 photos par profil.`
        },
        { status: 409 }
      );
    }

    const reservation = await env.DB.prepare(`
      UPDATE liens_photos_artistes
      SET date_utilisation = CURRENT_TIMESTAMP
      WHERE token_hash = ?
        AND revoque = 0
        AND date_utilisation IS NULL
        AND date_expiration > CURRENT_TIMESTAMP
    `).bind(tokenHash).run();

    if (!reservation.meta || reservation.meta.changes !== 1) {
      return Response.json(
        { erreur: "Ce lien a déjà été utilisé ou n'est plus valide." },
        { status: 403 }
      );
    }

    lienReserve = true;

    for (const element of televersements) {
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

      // Revérifie le quota à chaque insertion.
      const resultat = await env.DB.prepare(`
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

      if (!resultat.meta || resultat.meta.changes !== 1) {
        const erreur = new Error("Limite de 50 photos atteinte.");
        erreur.code = "QUOTA_ATTEINT";
        throw erreur;
      }

      const photoId = resultat.meta.last_row_id;

      if (!photoId) {
        throw new Error("Impossible d'enregistrer la photo.");
      }

      photosInserees.push(photoId);
    }

    return Response.json({
      message:
        "Photos reçues. Elles seront examinées par l'administrateur.",
      nombre: televersements.length,
      photosRestantes: Math.max(
        0,
        50 - nombreActuel - televersements.length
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

    if (lienReserve && tokenHash) {
      try {
        await env.DB.prepare(`
          UPDATE liens_photos_artistes
          SET date_utilisation = NULL
          WHERE token_hash = ?
            AND revoque = 0
        `).bind(tokenHash).run();
      } catch {}
    }

    if (error.code === "QUOTA_ATTEINT") {
      return Response.json(
        {
          erreur:
            "La limite de 50 photos a été atteinte. " +
            "Certaines photos n'ont pas été enregistrées."
        },
        { status: 409 }
      );
    }

    return Response.json(
      {
        erreur:
          "Impossible de recevoir les photos. Veuillez réessayer."
      },
      { status: 500 }
    );
  }
}
