
async function signer(message, secret) {
  const encoder = new TextEncoder();

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(message)
  );

  return btoa(String.fromCharCode(...new Uint8Array(signature)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

export async function onRequestPost({ request, env }) {
  if (!env.ADMIN_PASSWORD) {
    return Response.json(
      { erreur: "Configuration administrateur manquante." },
      { status: 500 }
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

  if (
    typeof data.password !== "string" ||
    data.password !== env.ADMIN_PASSWORD
  ) {
    return Response.json(
      { erreur: "Accès refusé." },
      { status: 401 }
    );
  }

  const expiration = Date.now() + 8 * 60 * 60 * 1000;
  const message = String(expiration);
  const signature = await signer(message, env.ADMIN_PASSWORD);
  const session = message + "." + signature;

  return Response.json(
    { message: "Connexion réussie." },
    {
      status: 200,
      headers: {
        "Set-Cookie":
          "admin_session=" + session +
          "; HttpOnly; Secure; SameSite=Strict; Path=/api/admin; Max-Age=28800"
      }
    }
  );
}
