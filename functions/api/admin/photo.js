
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

export async function onRequestGet({ request, env }) {
  if (!env.ADMIN_PASSWORD || !env.DB || !env.PHOTOS_BUCKET) {
    return new Response("Configuration indisponible.", {
      status: 500
    });
  }

  if (!(await verifierSession(request, env.ADMIN_PASSWORD))) {
    return new Response("Accès refusé.", {
      status: 401
    });
  }

  const url = new URL(request.url);
  const id = Number(url.searchParams.get("id"));

  if (!Number.isSafeInteger(id) || id <= 0) {
    return new Response("Identifiant de photo invalide.", {
      status: 400
    });
  }

  try {
    const photo = await env.DB.prepare(`
      SELECT cle_r2, type_mime
      FROM photos_artistes
      WHERE id = ?
      LIMIT 1
    `).bind(id).first();

    if (!photo) {
      return new Response("Photo introuvable.", {
        status: 404
      });
    }

    const typesAcceptes = [
      "image/jpeg",
      "image/png",
      "image/webp"
    ];

    if (!typesAcceptes.includes(photo.type_mime)) {
      return new Response("Format de photo non autorisé.", {
        status: 415
      });
    }

    const objet = await env.PHOTOS_BUCKET.get(photo.cle_r2);

    if (!objet) {
      return new Response("Fichier photo introuvable.", {
        status: 404
      });
    }

    return new Response(objet.body, {
      headers: {
        "Content-Type": photo.type_mime,
        "Content-Length": String(objet.size),
        "Cache-Control": "private, no-store",
        "X-Content-Type-Options": "nosniff",
        "Content-Disposition": "inline"
      }
    });

  } catch (error) {
    return new Response("Impossible de charger cette photo.", {
      status: 500
    });
  }
}
