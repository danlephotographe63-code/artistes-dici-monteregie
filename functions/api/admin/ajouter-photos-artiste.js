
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

export async function onRequestPost({ request, env }) {
  if (!env.ADMIN_PASSWORD || !env.DB || !env.PHOTOS_BUCKET) {
    return Response.json(
      { erreur: "Configuration du serveur manquante." },
      { status: 500 }
    );
  }

  if (!(await verifierSession(request, env.ADMIN_PASSWORD))) {
    return Response.json(
      { erreur: "Session administrateur invalide. Reconnectez-vous." },
      { status: 401 }
    );
  }

  const objetsR2 = [];
  const photosInserees = [];

  try {
    const formulaire = await request.formData();

    const artisteId = Number(formulaire.get("artiste_id"));

    if (!Number.isSafeInteger(artisteId) || artisteId <= 0) {
      return Response.json(
        { erreur: "Identifiant d'artiste invalide." },
        { status: 400 }
      );
    }

    const artiste = await env.DB.prepare(`
      SELECT id, candidature_id, discipline
      FROM artistes
      WHERE id = ?
      LIMIT 1
    `).bind(artisteId).first();

    if (!artiste || !artiste.candidature_id) {
      return Response.json(
        { erreur: "Artiste introuvable ou candidature associée manquante." },
        { status: 404 }
      );
    }

    const estGroupe = artiste.discipline === "groupes";
    const limiteProfil = estGroupe ? 1 : 50;
    const limiteEnvoi = estGroupe ? 1 : 10;

    const fichiers = formulaire.getAll("photos").filter(
      fichier => fichier instanceof File && fichier.size > 0
    );

    if (fichiers.length < 1 || fichiers.length > limiteEnvoi) {
      return Response.json(
        {
          erreur: estGroupe
            ? "Un groupe peut recevoir une seule photo au maximum."
            : "Sélectionnez entre 1 et 10 photos."
        },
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

      televersements.push({ fichier, extension });
    }

    const compte = await env.DB.prepare(`
      SELECT COUNT(*) AS total
      FROM photos_artistes
      WHERE artiste_id = ?
    `).bind(artiste.id).first();

    const photosExistantes = Number(compte?.total || 0);

    if (photosExistantes + fichiers.length > limiteProfil) {
      return Response.json(
        {
          erreur: estGroupe
            ? "Ce groupe possède déjà sa photo. Une seule photo est autorisée."
            : "Cette fiche ne peut pas dépasser 50 photos au total."
        },
        { status: 400 }
      );
    }

    for (const element of televersements) {
      const fichier = element.fichier;

      const nom = fichier.name
        .replace(/[^a-zA-Z0-9._-]/g, "_")
        .slice(0, 100) || "photo";

      const cle =
        `candidatures/${artiste.candidature_id}/${crypto.randomUUID()}.${element.extension}`;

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
        VALUES (?, ?, ?, ?, ?, ?, 'En attente')
      `).bind(
        artiste.candidature_id,
        artiste.id,
        nom,
        cle,
        fichier.type,
        fichier.size
      ).run();

      const photoId = resultat.meta?.last_row_id;

      if (!photoId) {
        throw new Error("Enregistrement de la photo impossible.");
      }

      photosInserees.push(photoId);
    }

    return Response.json({
      message: "Photos reçues et placées en attente d'approbation.",
      nombre: televersements.length
    });

  } catch (error) {
    for (const id of photosInserees) {
      try {
        await env.DB.prepare(`
          DELETE FROM photos_artistes WHERE id = ?
        `).bind(id).run();
      } catch {}
    }

    for (const cle of objetsR2) {
      try {
        await env.PHOTOS_BUCKET.delete(cle);
      } catch {}
    }

    return Response.json(
      { erreur: "Impossible de recevoir les photos. Veuillez réessayer." },
      { status: 500 }
    );
  }
}
