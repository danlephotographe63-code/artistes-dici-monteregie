
async function verifierSession(request, secret) {
  const cookies = request.headers.get("Cookie") || "";
  const match = cookies.match(/(?:^|;\s*)admin_session=([^;]+)/);

  if (!match) return false;

  try {
    const [expiration, signature] = decodeURIComponent(match[1]).split(".");

    if (!expiration || !signature || Date.now() > Number(expiration)) {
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
    const bytes = Uint8Array.from(atob(padded), c => c.charCodeAt(0));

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
  if (!env.ADMIN_PASSWORD) {
    return Response.json({ erreur: "Configuration manquante." }, { status: 500 });
  }

  if (!(await verifierSession(request, env.ADMIN_PASSWORD))) {
    return Response.json({ erreur: "Accès refusé." }, { status: 401 });
  }

  let data;

  try {
    data = await request.json();
  } catch {
    return Response.json({ erreur: "Requête invalide." }, { status: 400 });
  }

  const id = Number(data.id);
  const statut = data.statut;

  if (!Number.isInteger(id) || id < 1 ||
      !["En attente", "Acceptée", "Refusée"].includes(statut)) {
    return Response.json({ erreur: "Données invalides." }, { status: 400 });
  }

  try {
    const result = await env.DB.prepare(
      "UPDATE candidatures SET statut = ? WHERE id = ?"
    ).bind(statut, id).run();

    if (result.meta.changes === 0) {
      return Response.json({ erreur: "Candidature introuvable." }, { status: 404 });
    }

    return Response.json({ message: "Statut modifié avec succès." });
  } catch {
    return Response.json({ erreur: "Erreur de mise à jour." }, { status: 500 });
  }
}
