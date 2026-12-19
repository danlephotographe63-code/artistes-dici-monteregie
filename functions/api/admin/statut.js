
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

export async function onRequestPost({ request, env }) {
  if (!env.ADMIN_PASSWORD || !env.DB) {
    return Response.json(
      { erreur: "Configuration manquante." },
      { status: 500 }
    );
  }

  if (!(await verifierSession(request, env.ADMIN_PASSWORD))) {
    return Response.json(
      { erreur: "Accès refusé." },
      { status: 401 }
    );
  }

  let data;

  try {
    data = await request.json();
  } catch {
    return Response.json(
      { erreur: "Requête invalide." },
      { status: 400 }
    );
  }

  if (!data || typeof data !== "object" || Array.isArray(data)) {
    return Response.json(
      { erreur: "Les données soumises sont invalides." },
      { status: 400 }
    );
  }

  const id = Number(data.id);
  const statut = data.statut;

  if (
    !Number.isSafeInteger(id) ||
    id < 1 ||
    typeof statut !== "string" ||
    !["En attente", "Acceptée", "Refusée"].includes(statut)
  ) {
    return Response.json(
      { erreur: "Données invalides." },
      { status: 400 }
    );
  }

  try {
    const candidature = await env.DB.prepare(`
      SELECT
        id,
        nom,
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
      FROM candidatures
      WHERE id = ?
    `).bind(id).first();

    if (!candidature) {
      return Response.json(
        { erreur: "Candidature introuvable." },
        { status: 404 }
      );
    }

    const profil = await env.DB.prepare(`
      SELECT id, statut
      FROM artistes
      WHERE candidature_id = ?
      ORDER BY id ASC
      LIMIT 1
    `).bind(id).first();

    // Protection permanente des profils personnels ID 1 et ID 3.
    if (profil && [1, 3].includes(Number(profil.id))) {
      return Response.json(
        {
          erreur: "Cette candidature est protégée. Le profil associé ne peut pas être modifié."
        },
        { status: 403 }
      );
    }

    // Un profil déjà publié ne peut pas être modifié par cette route.
    if (profil && profil.statut === "Publie") {
      return Response.json(
        {
          erreur: "Ce profil est déjà publié. Son statut ne peut pas être modifié ici."
        },
        { status: 409 }
      );
    }

    if (statut === "Acceptée" && !profil) {
      // Création seulement si aucun profil n'existe.
      // Les quatre liens et le consentement sont transférés.
      // Le profil reste masqué jusqu'à sa publication manuelle.
      const creation = await env.DB.prepare(`
        INSERT INTO artistes (
          nom,
          discipline,
          municipalite,
          presentation,
          site_web,
          facebook,
          instagram,
          tiktok,
          liens_publics_autorises,
          description_oeuvres,
          contact_public,
          statut,
          candidature_id
        )
        SELECT
          nom,
          discipline,
          municipalite,
          presentation,
          site_web,
          facebook,
          instagram,
          tiktok,
          liens_publics_autorises,
          description_oeuvres,
          contact_public,
          'Masqué',
          id
        FROM candidatures
        WHERE id = ?
          AND NOT EXISTS (
            SELECT 1
            FROM artistes
            WHERE artistes.candidature_id = candidatures.id
          )
      `).bind(id).run();

      if (!creation.meta || creation.meta.changes !== 1) {
        return Response.json(
          {
            erreur: "Le profil n'a pas été créé. Un profil existe peut-être déjà pour cette candidature."
          },
          { status: 409 }
        );
      }
    }

    // Si un profil existe déjà et est masqué,
    // ses renseignements restent entièrement inchangés.
    // Aucun profil n'est publié automatiquement.

    await env.DB.prepare(`
      UPDATE candidatures
      SET statut = ?
      WHERE id = ?
    `).bind(statut, id).run();

    return Response.json({
      succes: true,
      message: statut === "Acceptée"
        ? "Candidature acceptée. Les liens et le consentement ont été transférés. Le profil reste masqué jusqu'à sa publication manuelle."
        : "Statut de la candidature modifié. Aucun profil existant n'a été supprimé ou publié."
    });

  } catch (error) {
    return Response.json(
      { erreur: "Erreur de mise à jour." },
      { status: 500 }
    );
  }
}
