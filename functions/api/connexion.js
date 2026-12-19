async function hasherSHA256(valeur) {
  const resultat = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(valeur)
  );

  return Array.from(new Uint8Array(resultat))
    .map(octet => octet.toString(16).padStart(2, "0"))
    .join("");
}

function creerJeton() {
  const octets = new Uint8Array(32);
  crypto.getRandomValues(octets);

  return Array.from(octets)
    .map(octet => octet.toString(16).padStart(2, "0"))
    .join("");
}

export async function onRequestPost({ request, env }) {
  try {
    if (!env.DB || !env.RESEND_API_KEY || !env.EMAIL_FROM) {
      return Response.json(
        { erreur: "Service de connexion indisponible." },
        { status: 500 }
      );
    }

    const donnees = await request.json();

    const courriel = typeof donnees.courriel === "string"
      ? donnees.courriel.trim().toLowerCase()
      : "";

    if (
      !courriel ||
      courriel.length > 254 ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(courriel)
    ) {
      return Response.json(
        { erreur: "Adresse courriel invalide." },
        { status: 400 }
      );
    }

    const reponseGenerique = {
      message:
        "Si cette adresse est associée à un profil admissible, un lien de connexion sera envoyé."
    };

    // Vérifier qu'un profil publié et accepté existe.
    const profil = await env.DB.prepare(`
      SELECT a.id
      FROM artistes a
      INNER JOIN candidatures c
        ON c.id = a.candidature_id
      WHERE LOWER(TRIM(c.courriel)) = ?
        AND LOWER(TRIM(a.statut)) = 'publie'
        AND LOWER(TRIM(c.statut)) = 'acceptée'
      LIMIT 1
    `).bind(courriel).first();

    if (!profil) {
      return Response.json(reponseGenerique);
    }

    // Limiter les demandes à une par minute par adresse.
    const demandeRecente = await env.DB.prepare(`
      SELECT id
      FROM connexions_artistes
      WHERE LOWER(TRIM(courriel)) = ?
        AND julianday(date_creation) >
            julianday('now', '-1 minute')
      LIMIT 1
    `).bind(courriel).first();

    if (demandeRecente) {
      return Response.json(reponseGenerique);
    }

    // Créer un lien temporaire de connexion.
    const token = creerJeton();
    const tokenHash = await hasherSHA256(token);

    const expiration = new Date(
      Date.now() + 15 * 60 * 1000
    ).toISOString();

    await env.DB.prepare(`
      INSERT INTO connexions_artistes (
        courriel,
        token_hash,
        date_expiration
      )
      VALUES (?, ?, ?)
    `).bind(
      courriel,
      tokenHash,
      expiration
    ).run();

    const lien =
      "https://artistes-dici-monteregie.pages.dev/" +
      "connexion-artiste.html?token=" + token;

    // Envoyer le courriel avec Resend.
    const resultat = await fetch(
      "https://api.resend.com/emails",
      {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${env.RESEND_API_KEY}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          from: env.EMAIL_FROM,
          to: [courriel],
          subject: "Votre lien de connexion – Artistes d'ici",
          html: `
            <div style="font-family:Arial,sans-serif;max-width:600px;margin:auto;color:#222;">
              <h2 style="color:#a98943;">Artistes d'ici – Montérégie</h2>

              <p>Bonjour,</p>

              <p>
                Vous avez demandé à accéder à votre espace personnel artiste.
              </p>

              <p>
                Cliquez sur le bouton ci-dessous pour poursuivre votre connexion.
              </p>

              <p style="margin:30px 0;">
                <a
                  href="${lien}"
                  style="background:#c4a34d;color:#111;padding:14px 22px;text-decoration:none;border-radius:6px;font-weight:bold;"
                >
                  Accéder à mon espace artiste
                </a>
              </p>

              <p>
                Ce lien est valide pendant 15 minutes et ne peut être utilisé qu'une seule fois.
              </p>

              <p>
                Si vous n'avez pas demandé ce lien, vous pouvez ignorer ce message.
              </p>

              <p>Artistes d'ici – Montérégie</p>
            </div>
          `
        })
      }
    );

    if (!resultat.ok) {
      // Supprimer le lien si l'envoi du courriel échoue.
      await env.DB.prepare(`
        DELETE FROM connexions_artistes
        WHERE token_hash = ?
      `).bind(tokenHash).run();

      return Response.json(
        { erreur: "Impossible d'envoyer le courriel de connexion." },
        { status: 502 }
      );
    }

    return Response.json(reponseGenerique, {
      headers: {
        "Cache-Control": "no-store"
      }
    });

  } catch (error) {
    return Response.json(
      { erreur: "Une erreur est survenue lors de la demande de connexion." },
      { status: 500 }
    );
  }
}

